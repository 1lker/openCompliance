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
        API_ORIGIN_EU, API_ORIGIN_IN, API_ORIGIN_US, ApiKey, BACKOFF_DOUBLINGS, BITLOCKER_SORT,
        DISK_ENCRYPTION_SORT, INSIGHTS_ORIGIN_EU, INSIGHTS_ORIGIN_IN, INSIGHTS_ORIGIN_US,
        JumpCloud, MAX_PAGE_LIMIT, SYSTEM_INSIGHTS_PAGE_LIMIT, valid_jumpcloud_id,
    },
    rules::{
        self, ADMIN_MFA, Administrator, BitlockerVolume, CATALOG, DIRECTORY_INSIGHTS_ENABLED,
        DIRECTORY_INSIGHTS_SCOPE, DISK_ENCRYPTION, DISK_ENCRYPTION_PARAMETERS,
        DirectoryInsightsPremium, DirectoryInsightsStatus, DiskEncryptionStanding,
        DiskEncryptionVolume, EXCLUDED_ACCOUNTS, EXCLUDED_SYSTEM_IDS, Inputs, JUDGES,
        LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, MAX_DAYS_SINCE_LAST_CHECKIN,
        ManagedSystem, MfaEnrollment, ORGANIZATIONS_SCOPE, Organization, Outcome, PROVIDERS_SCOPE,
        RULES, Receipt, RecordedRoster, SYSTEM_INSIGHTS_SCOPE, SYSTEMS_SCOPE, SourceError,
        SystemFde, SystemUser, USERS_MFA_CONFIGURED, USERS_MFA_CONFIGURED_V1, USERS_MFA_PARAMETERS,
        USERS_SCOPE, UserMfa, V1_RULES,
    },
    schedule, store,
    test_support::{
        FakeJumpCloud, ORG_ID, ORG_NAME, PROVIDER_ID, Reply, SYNTHETIC_API_KEY, SYS_LINUX_ID,
        SYS_LINUX_SERIAL, SYS_MAC_ID, SYS_MAC_SERIAL, SYS_WIN_ID, SYS_WIN_SERIAL, write_key_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome, Provider,
        health::{HealthChange, HealthState},
        portable,
    },
    device_roster::Platform,
    hr_roster::{self, Person, Roster, Status},
    server_secret::EncryptionSecret,
    test_settings::{Settings, Value},
};

const WORKSPACE: &str = "northwind";

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("https://app.northwind.example", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap()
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

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn readdressed_bundle(
    result: &CheckResult,
    edit: impl FnOnce(&mut serde_json::Value),
) -> portable::Bundle {
    let mut bundle = portable::export(WORKSPACE, result).unwrap();
    edit(&mut bundle.record);
    bundle.record.sort_all_objects();
    let bytes = serde_json::to_vec(&bundle.record).unwrap();
    bundle.check_id = format!(
        "{}-{}",
        result.collection().rule.check_prefix,
        sha256_hex(&bytes)
    );
    bundle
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

    for (raw, expected, expected_api, expected_insights) in [
        (None, Region::Us, API_ORIGIN_US, INSIGHTS_ORIGIN_US),
        (Some("us"), Region::Us, API_ORIGIN_US, INSIGHTS_ORIGIN_US),
        (Some("EU"), Region::Eu, API_ORIGIN_EU, INSIGHTS_ORIGIN_EU),
        (Some("in"), Region::In, API_ORIGIN_IN, INSIGHTS_ORIGIN_IN),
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
        assert_eq!(cfg.region().api_origin(), expected_api);
        assert_eq!(cfg.region().insights_origin(), expected_insights);
        assert_eq!(
            cfg.jumpcloud().api_origin().as_str().trim_end_matches('/'),
            expected_api
        );
        assert_eq!(
            cfg.jumpcloud()
                .insights_origin()
                .as_str()
                .trim_end_matches('/'),
            expected_insights
        );
        if expected != Region::Us {
            assert_ne!(
                cfg.jumpcloud().insights_origin().host_str(),
                Some("api.jumpcloud.com"),
                "non-US region must never direct its API key to the US Directory Insights host"
            );
        }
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
async fn client_paginates_users_and_administrators_at_spec_max_and_guards_gaps() {
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let make_user = |i: usize| {
        json!({
            "_id": format!("usr-{i:03}"),
            "username": format!("user{i}"),
            "email": format!("user{i}@northwind.example"),
            "activated": true,
            "suspended": false,
            "mfa": { "configured": true, "exclusion": false }
        })
    };
    let page1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_user).collect();
    let page2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 3)
        .map(make_user)
        .collect();
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "results": page1 })),
    );
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": page2 })),
    );

    let listing = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), MAX_PAGE_LIMIT + 3);
    assert!(
        fake.seen_org_headers()
            .iter()
            .all(|hdr| hdr.as_deref() == Some(ORG_ID)),
        "MSP x-org-id header must be sent on every org-scoped systemusers request"
    );
    let user_hits = fake.api_hits();
    for expected in [
        format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
    ] {
        assert!(
            user_hits.contains(&expected),
            "expected paginated systemusers request {expected} in {user_hits:?}"
        );
    }

    // Exact multiple of MAX_PAGE_LIMIT terminates cleanly on empty second page.
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": [] })),
    );
    let exact = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(exact.error, None);
    assert_eq!(exact.items.len(), MAX_PAGE_LIMIT);

    // Server error on page 2 -> PaginationGap while keeping page-1 records.
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::status(StatusCode::INTERNAL_SERVER_ERROR),
    );
    let gapped = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(gapped.error, Some(SourceError::PaginationGap));
    assert_eq!(gapped.items.len(), MAX_PAGE_LIMIT);

    // Repeated full page (loop guard) -> PaginationGap.
    let repeated: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_user).collect();
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": repeated })),
    );
    let looped = client.list_system_users(&key, Some(ORG_ID), deadline).await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));
    assert_eq!(looped.items.len(), MAX_PAGE_LIMIT);

    // Provider administrators pagination across two pages (never sends x-org-id).
    let make_admin = |i: usize| {
        json!({
            "id": format!("adm-{i:03}"),
            "email": format!("admin{i}@northwind.example"),
            "roleName": "Administrator",
            "suspended": false,
            "enableMultiFactor": true
        })
    };
    let ap1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_admin).collect();
    let ap2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 2)
        .map(make_admin)
        .collect();
    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        Reply::ok(json!({ "results": ap1 })),
    );
    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=id"
        ),
        Reply::ok(json!({ "results": ap2 })),
    );
    let admins = client
        .list_provider_administrators(&key, PROVIDER_ID, deadline)
        .await;
    assert_eq!(admins.error, None);
    assert_eq!(admins.items.len(), MAX_PAGE_LIMIT + 2);
    let admin_hits = fake.api_hits();
    for expected in [
        format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=id"
        ),
    ] {
        assert!(
            admin_hits.contains(&expected),
            "expected paginated administrators request {expected} in {admin_hits:?}"
        );
    }
}

#[tokio::test]
async fn client_classifies_401_402_403_and_429_distinctly() {
    let fake = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // 200 on POST /insights/directory/v1/events/count returns parsed count.
    fake.set(
        "/insights/directory/v1/events/count",
        Reply::ok(json!({ "count": 7 })),
    );
    let probe_ok = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe_ok.event_count, Some(7));
    assert_eq!(probe_ok.error, None);

    // 200 without required `count` field fails closed as InvalidResponse.
    fake.set("/insights/directory/v1/events/count", Reply::ok(json!({})));
    let probe_bad = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe_bad.event_count, None);
    assert_eq!(probe_bad.error, Some(SourceError::InvalidResponse));

    // 402 on Directory Insights is PaymentRequired (not enabled for org), distinct from 401/403.
    fake.set(
        "/insights/directory/v1/events/count",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );
    let probe_402 = client
        .probe_directory_insights(&key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe_402.event_count, None);
    assert_eq!(probe_402.error, Some(SourceError::PaymentRequired));

    // 403 on Directory Insights is ScopeDenied.
    fake.set(
        "/insights/directory/v1/events/count",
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

#[tokio::test]
async fn client_eu_key_is_never_sent_to_us_directory_insights_host() {
    use axum::{
        extract::State,
        handler::Handler,
        http::{HeaderMap, Method, Uri},
        response::{IntoResponse, Response},
    };
    use tokio::net::TcpListener;
    use url::Url;

    #[derive(Default)]
    struct Seen {
        hits: Mutex<Vec<(String, String, Option<String>)>>,
    }

    async fn record_handler(
        State(seen): State<Arc<Seen>>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
    ) -> Response {
        let key = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        seen.hits
            .lock()
            .unwrap()
            .push((method.to_string(), uri.path().to_owned(), key));
        (StatusCode::OK, axum::Json(json!({ "count": 4 }))).into_response()
    }

    async fn start_listener() -> (Url, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let app = record_handler.with_state(seen.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        (origin, seen)
    }

    // Production region mapping routes EU away from the US host.
    assert_eq!(Region::Us.insights_origin(), "https://api.jumpcloud.com");
    assert_eq!(Region::Eu.insights_origin(), "https://api.eu.jumpcloud.com");
    assert_eq!(Region::In.insights_origin(), "https://api.in.jumpcloud.com");

    // Client bound to regional EU endpoints never sends the EU key to the US insights listener
    // or the API origin when probing Directory Insights.
    let (eu_api_origin, eu_api_seen) = start_listener().await;
    let (eu_insights_origin, eu_insights_seen) = start_listener().await;
    let (_us_insights_origin, us_insights_seen) = start_listener().await;

    let eu_client = JumpCloud::new(eu_api_origin, eu_insights_origin).unwrap();
    let eu_key = ApiKey::parse("jc-eu-synthetic-key-00000000000000000002").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let probe = eu_client
        .probe_directory_insights(&eu_key, None, Utc::now(), deadline)
        .await;
    assert_eq!(probe.error, None);
    assert_eq!(probe.event_count, Some(4));
    assert!(
        us_insights_seen.hits.lock().unwrap().is_empty(),
        "EU key must never be sent to the US Directory Insights host"
    );
    assert!(
        eu_api_seen.hits.lock().unwrap().is_empty(),
        "Directory Insights probe must target insights_origin, not api_origin"
    );
    let eu_hits = eu_insights_seen.hits.lock().unwrap();
    assert_eq!(eu_hits.len(), 1);
    assert_eq!(eu_hits[0].0, "POST");
    assert_eq!(eu_hits[0].1, "/insights/directory/v1/events/count");
    assert_eq!(
        eu_hits[0].2.as_deref(),
        Some("jc-eu-synthetic-key-00000000000000000002")
    );
}

#[tokio::test]
async fn client_omits_x_org_id_on_provider_administrators_for_msp_connections() {
    use axum::{
        extract::State,
        handler::Handler,
        http::{HeaderMap, Uri},
        response::{IntoResponse, Response},
    };
    use tokio::net::TcpListener;
    use url::Url;

    #[derive(Default)]
    struct MspRecorder {
        requests: Mutex<Vec<(String, Option<String>)>>,
    }

    async fn msp_handler(
        State(rec): State<Arc<MspRecorder>>,
        uri: Uri,
        headers: HeaderMap,
    ) -> Response {
        let org_hdr = headers
            .get("x-org-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        rec.requests
            .lock()
            .unwrap()
            .push((uri.path().to_owned(), org_hdr.clone()));

        if uri.path().starts_with("/api/v2/providers/") {
            // JumpCloud v2 Multi-Tenant Portal Headers spec documents HTTP 403 when x-org-id is
            // sent on an unsupported route.
            if org_hdr.is_some() {
                return (
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({ "message": "x-org-id unsupported on provider route" })),
                )
                    .into_response();
            }
            return (
                StatusCode::OK,
                axum::Json(json!({
                    "results": [{
                        "id": "adm-msp-1",
                        "email": "msp@northwind.example",
                        "roleName": "Administrator",
                        "suspended": false,
                        "enableMultiFactor": true
                    }]
                })),
            )
                .into_response();
        }

        // Org-scoped endpoints require x-org-id on MSP connections.
        if org_hdr.as_deref() != Some(ORG_ID) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "message": "x-org-id required" })),
            )
                .into_response();
        }
        if uri.path() == format!("/api/organizations/{ORG_ID}") {
            return (
                StatusCode::OK,
                axum::Json(json!({
                    "_id": ORG_ID,
                    "displayName": ORG_NAME,
                    "settings": {
                        "requireAdminMFA": true,
                        "features": { "directoryInsights": { "enabled": true } }
                    }
                })),
            )
                .into_response();
        }
        if uri.path() == "/api/systemusers" {
            return (StatusCode::OK, axum::Json(json!({ "results": [] }))).into_response();
        }
        if uri.path() == "/api/systems" {
            return (
                StatusCode::OK,
                axum::Json(json!({ "totalCount": 0, "results": [] })),
            )
                .into_response();
        }
        if uri.path() == "/api/v2/systeminsights/disk_encryption"
            || uri.path() == "/api/v2/systeminsights/bitlocker_info"
        {
            return (StatusCode::OK, axum::Json(json!([]))).into_response();
        }
        if uri.path() == "/insights/directory/v1/events/count" {
            return (StatusCode::OK, axum::Json(json!({ "count": 1 }))).into_response();
        }
        StatusCode::NOT_FOUND.into_response()
    }

    let rec = Arc::new(MspRecorder::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let app = msp_handler.with_state(rec.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let (_dir, key_path) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(WORKSPACE, origin.clone(), origin, key_path);
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let observed = schedule::observe(
        &config,
        ORG_ID,
        ORG_NAME,
        true,
        Some(PROVIDER_ID),
        Some(key),
        None,
        Settings::defaults(USERS_MFA_PARAMETERS.parameters),
        Settings::defaults(LEAVERS_PARAMETERS.parameters),
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters),
        deadline,
    )
    .await;

    assert_eq!(observed.failure, None);
    assert_eq!(observed.inputs.organization_error, None);
    assert_eq!(observed.inputs.administrators_error, None);
    assert_eq!(observed.inputs.users_error, None);
    assert_eq!(observed.inputs.insights_error, None);
    assert_eq!(observed.inputs.systems_error, None);
    assert_eq!(observed.inputs.disk_encryption_error, None);
    assert_eq!(observed.inputs.bitlocker_error, None);
    assert_eq!(
        observed.inputs.administrators.as_ref().map(Vec::len),
        Some(1)
    );

    let seen = rec.requests.lock().unwrap();
    for expected_path in [
        "/api/systems",
        "/api/v2/systeminsights/disk_encryption",
        "/api/v2/systeminsights/bitlocker_info",
    ] {
        let req = seen
            .iter()
            .find(|(path, _)| path == expected_path)
            .unwrap_or_else(|| panic!("expected MSP call to {expected_path}"));
        assert_eq!(
            req.1.as_deref(),
            Some(ORG_ID),
            "MSP call to {expected_path} must include x-org-id"
        );
    }
    let admin_req = seen
        .iter()
        .find(|(path, _)| path == &format!("/api/v2/providers/{PROVIDER_ID}/administrators"))
        .expect("provider administrators endpoint must be called");
    assert_eq!(
        admin_req.1, None,
        "GET /api/v2/providers/{{provider_id}}/administrators must NEVER send x-org-id"
    );
    for (path, hdr) in seen.iter() {
        if !path.starts_with("/api/v2/providers/") {
            assert_eq!(
                hdr.as_deref(),
                Some(ORG_ID),
                "org-scoped endpoint {path} must send x-org-id on MSP connection"
            );
        }
    }
}

#[tokio::test]
async fn client_handles_huge_retry_after_zero_storm_429_recovery_and_slow_bodies() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        extract::State,
        handler::Handler,
        response::{IntoResponse, Response},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use url::Url;

    // 1. Huge Retry-After (u64::MAX) never panics and returns RateLimited immediately on both
    //    GET and Directory Insights POST.
    {
        struct HugeState {
            hits: AtomicUsize,
        }
        async fn huge_handler(State(state): State<Arc<HugeState>>) -> Response {
            state.hits.fetch_add(1, Ordering::SeqCst);
            let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                "18446744073709551615".parse().unwrap(),
            );
            resp
        }
        let state = Arc::new(HugeState {
            hits: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let app = huge_handler.with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });

        let client = JumpCloud::new(origin.clone(), origin).unwrap();
        let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);

        let org_err = client
            .get_organization(&key, ORG_ID, None, deadline)
            .await
            .unwrap_err();
        assert_eq!(org_err, SourceError::RateLimited);
        assert_eq!(state.hits.load(Ordering::SeqCst), 1);

        let probe = client
            .probe_directory_insights(&key, None, Utc::now(), deadline)
            .await;
        assert_eq!(probe.error, Some(SourceError::RateLimited));
        assert_eq!(state.hits.load(Ordering::SeqCst), 2);
    }

    // 2. Retry-After: 0 storm uses doubling backoff, stops at BACKOFF_DOUBLINGS + 1 retries (and
    //    stops before deadline when tight), and always reports RateLimited (never Unavailable) on
    //    both GET and Directory Insights POST.
    {
        struct StormState {
            hits: AtomicUsize,
        }
        async fn storm_handler(State(state): State<Arc<StormState>>) -> Response {
            state.hits.fetch_add(1, Ordering::SeqCst);
            let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, "0".parse().unwrap());
            resp
        }
        let state = Arc::new(StormState {
            hits: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let app = storm_handler.with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });

        let unit = Duration::from_millis(5);
        let client = JumpCloud::new(origin.clone(), origin)
            .unwrap()
            .with_backoff_unit(unit);
        let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
        let steps: u32 = (0..=BACKOFF_DOUBLINGS).map(|step| 2u32.pow(step)).sum();

        // Cap-bounded GET storm
        let started = std::time::Instant::now();
        let err = client
            .get_organization(&key, ORG_ID, None, Instant::now() + Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(err, SourceError::RateLimited);
        assert_eq!(
            state.hits.swap(0, Ordering::SeqCst),
            BACKOFF_DOUBLINGS as usize + 2
        );
        assert!(started.elapsed() >= unit * steps);

        // Cap-bounded Directory Insights POST storm
        let probe = client
            .probe_directory_insights(
                &key,
                None,
                Utc::now(),
                Instant::now() + Duration::from_secs(10),
            )
            .await;
        assert_eq!(probe.error, Some(SourceError::RateLimited));
        assert_eq!(
            state.hits.swap(0, Ordering::SeqCst),
            BACKOFF_DOUBLINGS as usize + 2
        );

        // Tight deadline cuts storm short and still reports RateLimited (never Unavailable)
        let tight = Instant::now() + Duration::from_millis(25);
        let probe_tight = client
            .probe_directory_insights(&key, None, Utc::now(), tight)
            .await;
        assert_eq!(probe_tight.error, Some(SourceError::RateLimited));
        assert!(
            state.hits.swap(0, Ordering::SeqCst) < BACKOFF_DOUBLINGS as usize + 2,
            "tight deadline must cut the Retry-After: 0 storm short"
        );
    }

    // 3. 429 retry recovery succeeds on both GET and Directory Insights POST.
    {
        struct RecoverState {
            hits: AtomicUsize,
        }
        async fn recover_handler(
            State(state): State<Arc<RecoverState>>,
            uri: axum::http::Uri,
        ) -> Response {
            let n = state.hits.fetch_add(1, Ordering::SeqCst);
            if n.is_multiple_of(2) {
                let mut resp = StatusCode::TOO_MANY_REQUESTS.into_response();
                resp.headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, "0".parse().unwrap());
                return resp;
            }
            if uri.path().ends_with("/events/count") {
                return (StatusCode::OK, axum::Json(json!({ "count": 9 }))).into_response();
            }
            (
                StatusCode::OK,
                axum::Json(json!({ "_id": ORG_ID, "displayName": ORG_NAME })),
            )
                .into_response()
        }
        let state = Arc::new(RecoverState {
            hits: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let app = recover_handler.with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });

        let client = JumpCloud::new(origin.clone(), origin)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(5));
        let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);

        let org = client
            .get_organization(&key, ORG_ID, None, deadline)
            .await
            .expect("GET must recover after transient 429");
        assert_eq!(org.id, ORG_ID);
        assert_eq!(state.hits.load(Ordering::SeqCst), 2);

        let probe = client
            .probe_directory_insights(&key, None, Utc::now(), deadline)
            .await;
        assert_eq!(probe.error, None);
        assert_eq!(probe.event_count, Some(9));
        assert_eq!(state.hits.load(Ordering::SeqCst), 4);
    }

    // 4. Slow response body stops at deadline (timeout_at wraps response.bytes()), and an
    //    already-expired deadline skips sending altogether.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_task = accepted.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted_task.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf).await;
                    // Send HTTP 200 headers immediately, then stall mid-body past the deadline.
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"_id\":",
                        )
                        .await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                });
            }
        });

        let origin = Url::parse(&format!("http://{addr}")).unwrap();
        let client = JumpCloud::new(origin.clone(), origin).unwrap();
        let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();

        // Already-expired deadline must not even connect.
        let expired = client
            .get_organization(&key, ORG_ID, None, Instant::now())
            .await
            .unwrap_err();
        assert_eq!(expired, SourceError::Unavailable);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // Slow body is cut off at deadline (well before the 3s server stall or 10s REQUEST_TIMEOUT).
        let started = std::time::Instant::now();
        let slow = client
            .get_organization(
                &key,
                ORG_ID,
                None,
                Instant::now() + Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        assert_eq!(slow, SourceError::Unavailable);
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "slow body must be bounded by deadline, took {:?}",
            started.elapsed()
        );
        server.abort();
    }
}

#[tokio::test]
async fn client_fails_closed_when_paginated_results_field_is_missing() {
    let fake = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // Page 1 missing `results` -> InvalidResponse on all three listings.
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "message": "gateway error" })),
    );
    assert_eq!(
        client
            .list_organizations(&key, None, deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse
    );

    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        Reply::ok(json!({})),
    );
    let admins_p1 = client
        .list_provider_administrators(&key, PROVIDER_ID, deadline)
        .await;
    assert!(admins_p1.items.is_empty());
    assert_eq!(admins_p1.error, Some(SourceError::InvalidResponse));

    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({})),
    );
    let users_p1 = client.list_system_users(&key, None, deadline).await;
    assert!(users_p1.items.is_empty());
    assert_eq!(users_p1.error, Some(SourceError::InvalidResponse));

    // Page 2 missing `results` -> PaginationGap (preserving page-1 items), NEVER clean completion.
    let users_page1: Vec<_> = (0..MAX_PAGE_LIMIT)
        .map(|i| {
            json!({
                "_id": format!("usr-{i:03}"),
                "username": format!("user{i}"),
                "email": format!("user{i}@northwind.example"),
                "activated": true,
                "suspended": false,
                "mfa": { "configured": true, "exclusion": false }
            })
        })
        .collect();
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "results": users_page1 })),
    );
    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "message": "gateway error" })),
    );
    let users_p2 = client.list_system_users(&key, None, deadline).await;
    assert_eq!(users_p2.items.len(), MAX_PAGE_LIMIT);
    assert_eq!(users_p2.error, Some(SourceError::PaginationGap));

    let admins_page1: Vec<_> = (0..MAX_PAGE_LIMIT)
        .map(|i| {
            json!({
                "id": format!("adm-{i:03}"),
                "email": format!("admin{i}@northwind.example"),
                "roleName": "Administrator",
                "suspended": false,
                "enableMultiFactor": true
            })
        })
        .collect();
    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        Reply::ok(json!({ "results": admins_page1 })),
    );
    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=id"
        ),
        Reply::ok(json!({})),
    );
    let admins_p2 = client
        .list_provider_administrators(&key, PROVIDER_ID, deadline)
        .await;
    assert_eq!(admins_p2.items.len(), MAX_PAGE_LIMIT);
    assert_eq!(admins_p2.error, Some(SourceError::PaginationGap));

    let orgs_page1: Vec<_> = (0..MAX_PAGE_LIMIT)
        .map(|i| json!({ "_id": format!("org-{i:03}"), "displayName": format!("Org {i}") }))
        .collect();
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "results": orgs_page1 })),
    );
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({})),
    );
    assert_eq!(
        client
            .list_organizations(&key, None, deadline)
            .await
            .unwrap_err(),
        SourceError::PaginationGap
    );
}

#[tokio::test]
async fn client_accepts_equal_dual_ids_and_null_role_names_and_rejects_conflicting_ids() {
    let fake = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // Equal `_id` + `id` succeeds on all four record types, and `roleNames: null` parses as empty.
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({
            "results": [{ "_id": ORG_ID, "id": ORG_ID, "displayName": ORG_NAME }]
        })),
    );
    let orgs = client
        .list_organizations(&key, None, deadline)
        .await
        .unwrap();
    assert_eq!(orgs.len(), 1);
    assert_eq!(orgs[0].id, ORG_ID);

    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::ok(json!({
            "_id": ORG_ID,
            "id": ORG_ID,
            "displayName": ORG_NAME,
            "settings": { "requireAdminMFA": true }
        })),
    );
    let detail = client
        .get_organization(&key, ORG_ID, None, deadline)
        .await
        .unwrap();
    assert_eq!(detail.id, ORG_ID);

    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        Reply::ok(json!({
            "results": [
                {
                    "_id": "adm-dual",
                    "id": "adm-dual",
                    "email": "dual@northwind.example",
                    "roleName": "Administrator",
                    "roleNames": null,
                    "suspended": false,
                    "enableMultiFactor": true
                },
                {
                    "_id": "adm-null-roles",
                    "email": "nullroles@northwind.example",
                    "roleName": null,
                    "roleNames": null,
                    "suspended": false,
                    "enableMultiFactor": true
                }
            ]
        })),
    );
    let admins = client
        .list_provider_administrators(&key, PROVIDER_ID, deadline)
        .await;
    assert_eq!(admins.error, None);
    assert_eq!(admins.items.len(), 2);
    assert_eq!(admins.items[0].id, "adm-dual");
    assert_eq!(admins.items[0].role_name.as_deref(), Some("Administrator"));
    assert_eq!(admins.items[1].id, "adm-null-roles");
    assert_eq!(admins.items[1].role_name, None);

    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({
            "results": [{
                "_id": "usr-dual",
                "id": "usr-dual",
                "username": "dual",
                "email": "dual@northwind.example",
                "activated": true,
                "suspended": false,
                "mfa": { "configured": true, "exclusion": false }
            }]
        })),
    );
    let users = client.list_system_users(&key, None, deadline).await;
    assert_eq!(users.error, None);
    assert_eq!(users.items.len(), 1);
    assert_eq!(users.items[0].id, "usr-dual");

    // Conflicting `_id` and `id` fail closed as InvalidResponse on all four record types.
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({
            "results": [{ "_id": ORG_ID, "id": "other-org", "displayName": ORG_NAME }]
        })),
    );
    assert_eq!(
        client
            .list_organizations(&key, None, deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse
    );

    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::ok(json!({ "_id": ORG_ID, "id": "other-org", "displayName": ORG_NAME })),
    );
    assert_eq!(
        client
            .get_organization(&key, ORG_ID, None, deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse
    );

    fake.set(
        &format!(
            "/api/v2/providers/{PROVIDER_ID}/administrators?limit={MAX_PAGE_LIMIT}&skip=0&sort=id"
        ),
        Reply::ok(json!({
            "results": [{ "_id": "adm-a", "id": "adm-b", "enableMultiFactor": true }]
        })),
    );
    assert_eq!(
        client
            .list_provider_administrators(&key, PROVIDER_ID, deadline)
            .await
            .error,
        Some(SourceError::InvalidResponse)
    );

    fake.set(
        &format!("/api/systemusers?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({
            "results": [{ "_id": "usr-a", "id": "usr-b", "activated": true, "suspended": false }]
        })),
    );
    assert_eq!(
        client.list_system_users(&key, None, deadline).await.error,
        Some(SourceError::InvalidResponse)
    );

    // Missing both `_id` and `id` fails closed as InvalidResponse.
    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::ok(json!({ "displayName": ORG_NAME })),
    );
    assert_eq!(
        client
            .get_organization(&key, ORG_ID, None, deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse
    );

    // Leading/trailing whitespace in path IDs is rejected without contacting JumpCloud.
    let hits_before = fake.hits().len();
    assert_eq!(
        client
            .get_organization(&key, &format!(" {ORG_ID} "), None, deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse
    );
    assert_eq!(
        client
            .list_provider_administrators(&key, &format!(" {PROVIDER_ID} "), deadline)
            .await
            .error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(fake.hits().len(), hits_before);
}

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
async fn client_paginates_list_organizations_across_multiple_pages() {
    let fake = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let make_org = |i: usize| {
        json!({
            "_id": format!("org-{i:03}"),
            "displayName": format!("Organisation {i}")
        })
    };
    let page1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_org).collect();
    let page2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 3).map(make_org).collect();
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "results": page1 })),
    );
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": page2 })),
    );

    let orgs = client
        .list_organizations(&key, None, deadline)
        .await
        .unwrap();
    assert_eq!(orgs.len(), MAX_PAGE_LIMIT + 3);
    assert_eq!(orgs[0].id, "org-000");
    assert_eq!(
        orgs[MAX_PAGE_LIMIT + 2].id,
        format!("org-{:03}", MAX_PAGE_LIMIT + 2)
    );
    assert!(
        fake.api_hits().iter().any(|hit| hit
            == &format!(
                "/api/organizations?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"
            )),
        "list_organizations must request page 2 with sort=_id"
    );

    // Exact multiple terminates cleanly on empty second page.
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": [] })),
    );
    let exact = client
        .list_organizations(&key, None, deadline)
        .await
        .unwrap();
    assert_eq!(exact.len(), MAX_PAGE_LIMIT);

    // Repeated full page fails closed with PaginationGap.
    let repeated: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_org).collect();
    fake.set(
        &format!("/api/organizations?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "results": repeated })),
    );
    assert_eq!(
        client
            .list_organizations(&key, None, deadline)
            .await
            .unwrap_err(),
        SourceError::PaginationGap
    );
}

#[tokio::test]
async fn fake_jumpcloud_validates_method_insights_body_split_origins_and_429_recovery() {
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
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

#[test]
fn organization_error_uses_partial_coverage_when_secondary_read_observed_data() {
    // 1. admin-mfa: organization_error with provider administrators observed -> Partial (not Unknown).
    let mut admin_partial = passing_provider_inputs();
    admin_partial.organization = None;
    admin_partial.organization_error = Some(SourceError::ScopeDenied);
    let res_admin_partial = &rules::evaluate_all(WORKSPACE, &admin_partial)[0];
    assert_eq!(
        res_admin_partial.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_admin_partial.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        res_admin_partial.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert_offline_replay_matches(&admin_partial);

    // Provider admin missing MFA with organization_error -> Failed with Partial coverage.
    let mut admin_partial_fail = admin_partial.clone();
    admin_partial_fail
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
    let res_admin_fail = &rules::evaluate_all(WORKSPACE, &admin_partial_fail)[0];
    assert_eq!(res_admin_fail.outcome(), ContractOutcome::Failed);
    assert_eq!(
        res_admin_fail.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_offline_replay_matches(&admin_partial_fail);

    // 2. admin-mfa: organization_error with nothing observed from administrators -> Unknown.
    let mut admin_unknown = passing_provider_inputs();
    admin_unknown.organization = None;
    admin_unknown.organization_error = Some(SourceError::ScopeDenied);
    admin_unknown.administrators = Some(Vec::new());
    admin_unknown.administrators_error = Some(SourceError::ScopeDenied);
    let res_admin_unknown = &rules::evaluate_all(WORKSPACE, &admin_unknown)[0];
    assert_eq!(
        res_admin_unknown.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_admin_unknown.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_offline_replay_matches(&admin_unknown);

    // Single-org tenant with organization_error -> nothing observed -> Unknown.
    let mut single_unknown = passing_provider_inputs();
    single_unknown.provider_id = None;
    single_unknown.administrators = None;
    single_unknown.organization = None;
    single_unknown.organization_error = Some(SourceError::ScopeDenied);
    let res_single_unknown = &rules::evaluate_all(WORKSPACE, &single_unknown)[0];
    assert_eq!(
        res_single_unknown.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_single_unknown.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_offline_replay_matches(&single_unknown);

    // 3. directory-insights-enabled: organization_error with successful probe -> Partial (not Unknown).
    let mut di_partial = passing_provider_inputs();
    di_partial.organization = None;
    di_partial.organization_error = Some(SourceError::ScopeDenied);
    di_partial.insights_event_count = Some(2);
    di_partial.insights_error = None;
    let res_di_partial = &rules::evaluate_all(WORKSPACE, &di_partial)[3];
    assert_eq!(
        res_di_partial.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_di_partial.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        res_di_partial.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert_offline_replay_matches(&di_partial);

    // 4. directory-insights-enabled: organization_error with failed or skipped probe -> Unknown.
    let mut di_unknown_err = passing_provider_inputs();
    di_unknown_err.organization = None;
    di_unknown_err.organization_error = Some(SourceError::ScopeDenied);
    di_unknown_err.insights_event_count = None;
    di_unknown_err.insights_error = Some(SourceError::ScopeDenied);
    let res_di_unknown_err = &rules::evaluate_all(WORKSPACE, &di_unknown_err)[3];
    assert_eq!(
        res_di_unknown_err.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_di_unknown_err.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_offline_replay_matches(&di_unknown_err);

    let mut di_unknown_skip = passing_provider_inputs();
    di_unknown_skip.organization = None;
    di_unknown_skip.organization_error = Some(SourceError::ScopeDenied);
    di_unknown_skip.insights_event_count = None;
    di_unknown_skip.insights_error = None;
    let res_di_unknown_skip = &rules::evaluate_all(WORKSPACE, &di_unknown_skip)[3];
    assert_eq!(
        res_di_unknown_skip.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        res_di_unknown_skip.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_offline_replay_matches(&di_unknown_skip);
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

#[test]
fn users_mfa_evaluates_webauthn_totp_only_and_missing_mfa_fields() {
    // WebAuthn / Push / JumpCloud Go user: mfa.configured == true, totp_enabled == false -> Passed.
    let mut webauthn_pass = passing_provider_inputs();
    webauthn_pass.users = vec![active_user(
        "usr-webauthn",
        "webauthn@northwind.example",
        mfa_ok(),
        Some(false),
    )];
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &webauthn_pass)[1].outcome(),
        ContractOutcome::Passed
    );
    assert_offline_replay_matches(&webauthn_pass);

    // WebAuthn / Push user with mfa.configured absent + totp_enabled == false -> InsufficientEvidence
    // (totp_enabled: false must NEVER fail a user on its own).
    let mut mfa_configured_absent = passing_provider_inputs();
    mfa_configured_absent.users.push(active_user(
        "usr-webauthn-unknown",
        "webauthn-unknown@northwind.example",
        Some(UserMfa {
            configured: None,
            exclusion: Some(false),
            exclusion_until: None,
            exclusion_days: None,
        }),
        Some(false),
    ));
    let absent_res = &rules::evaluate_all(WORKSPACE, &mfa_configured_absent)[1];
    assert_eq!(absent_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        absent_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_offline_replay_matches(&mfa_configured_absent);

    // Same user listed in excluded_accounts -> classified into missingMfa (not failing) in judged.
    let mut excluded_absent = mfa_configured_absent.clone();
    excluded_absent.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: vec!["usr-webauthn-unknown".to_owned()],
            },
        )
        .into_vec();
    let excl_absent_res = &rules::evaluate_all(WORKSPACE, &excluded_absent)[1];
    assert_eq!(excl_absent_res.outcome(), ContractOutcome::Passed);
    let excl_bundle = portable::export(WORKSPACE, excl_absent_res).unwrap();
    assert_eq!(excl_bundle.record["judged"]["failing"], json!([]));
    assert_eq!(
        excl_bundle.record["judged"]["missingMfa"],
        json!(["usr-webauthn-unknown"])
    );
    assert_offline_replay_matches(&excluded_absent);

    // TOTP-only user with no mfa object + totp_enabled == true -> Passed.
    let mut totp_only_no_mfa = passing_provider_inputs();
    totp_only_no_mfa.users = vec![active_user(
        "usr-totp-only",
        "totp@northwind.example",
        None,
        Some(true),
    )];
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &totp_only_no_mfa)[1].outcome(),
        ContractOutcome::Passed
    );
    assert_offline_replay_matches(&totp_only_no_mfa);

    // TOTP user with mfa.configured == true + totp_enabled == true -> Passed.
    let mut totp_with_mfa = passing_provider_inputs();
    totp_with_mfa.users = vec![active_user(
        "usr-totp-mfa",
        "totp-mfa@northwind.example",
        mfa_ok(),
        Some(true),
    )];
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &totp_with_mfa)[1].outcome(),
        ContractOutcome::Passed
    );
    assert_offline_replay_matches(&totp_with_mfa);

    // No mfa object + totp_enabled == false -> InsufficientEvidence (NEVER Failed).
    let mut no_mfa_totp_false = passing_provider_inputs();
    no_mfa_totp_false.users.push(active_user(
        "usr-no-mfa-false",
        "nomfa-false@northwind.example",
        None,
        Some(false),
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &no_mfa_totp_false)[1].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&no_mfa_totp_false);

    // No mfa object + totp_enabled == None -> InsufficientEvidence.
    let mut no_mfa_totp_none = passing_provider_inputs();
    no_mfa_totp_none.users.push(active_user(
        "usr-no-mfa-none",
        "nomfa-none@northwind.example",
        None,
        None,
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &no_mfa_totp_none)[1].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&no_mfa_totp_none);

    // Present mfa object decides: mfa.configured == false fails even if totp_enabled == true.
    let mut mfa_false_totp_true = passing_provider_inputs();
    mfa_false_totp_true.users.push(active_user(
        "usr-mfa-false",
        "mfa-false@northwind.example",
        mfa_off(),
        Some(true),
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &mfa_false_totp_true)[1].outcome(),
        ContractOutcome::Failed
    );
    assert_offline_replay_matches(&mfa_false_totp_true);

    // Present mfa object with mfa.configured == None is InsufficientEvidence even if totp_enabled == true.
    let mut mfa_none_totp_true = passing_provider_inputs();
    mfa_none_totp_true.users.push(active_user(
        "usr-mfa-none-totp-true",
        "mfa-none@northwind.example",
        Some(UserMfa {
            configured: None,
            exclusion: Some(false),
            exclusion_until: None,
            exclusion_days: None,
        }),
        Some(true),
    ));
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &mfa_none_totp_true)[1].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&mfa_none_totp_true);
}

#[test]
fn users_mfa_judged_fits_portable_export_with_three_thousand_24_char_ids_and_exclusions() {
    // 3,000 non-excluded 24-char failing user IDs (~81 KiB alone) + 2 excluded failing IDs:
    // must still fit within portable::MAX_BYTES (64 KiB), keep excluded IDs for replay parity,
    // keep the largest prefix of failing IDs that fits, and verify offline via verify_judged.
    let excluded_ids = vec![
        "5f1a2b3c4d5e6f7a8b9ce001".to_owned(),
        "5f1a2b3c4d5e6f7a8b9ce002".to_owned(),
    ];
    let mut huge_failing = passing_provider_inputs();
    huge_failing.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: excluded_ids.clone(),
            },
        )
        .into_vec();
    for id in &excluded_ids {
        huge_failing.users.push(active_user(
            id,
            &format!("{id}@northwind.example"),
            mfa_off(),
            Some(false),
        ));
    }
    for i in 0..3_000 {
        let id = format!("5f1a2b3c4d5e6f7a8b9c{i:04}");
        assert_eq!(id.len(), 24);
        huge_failing.users.push(active_user(
            &id,
            &format!("bulk{i:04}@northwind.example"),
            mfa_off(),
            Some(false),
        ));
    }

    let fail_res = &rules::evaluate_all(WORKSPACE, &huge_failing)[1];
    assert_eq!(fail_res.outcome(), ContractOutcome::Failed);
    assert!(
        portable::fits(WORKSPACE, fail_res),
        "3,000 24-char failing users must fit within one 64 KiB portable export"
    );
    let fail_bundle = portable::export(WORKSPACE, fail_res).unwrap();
    let fail_bytes = serde_json::to_vec(&fail_bundle).unwrap();
    let fail_digest = format!("sha256:{}", sha256_hex(&fail_bytes));
    let verified = portable::verify_judged(fail_bytes.as_slice(), &fail_digest, RULES, &JUDGES)
        .expect("portable::verify_judged must accept trimmed 3,000-user bundle");
    assert_eq!(verified.outcome, ContractOutcome::Failed);

    let kept_failing = fail_bundle.record["judged"]["failing"].as_array().unwrap();
    let omitted_failing = fail_bundle.record["judged"]["failingOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(omitted_failing > 0, "expected judged failing list to trim");
    assert!(
        kept_failing.len() > excluded_ids.len(),
        "expected largest-prefix trimming to retain non-excluded failing IDs that fit"
    );
    assert_eq!(
        kept_failing.len() + omitted_failing,
        3_000 + excluded_ids.len()
    );
    for id in &excluded_ids {
        assert!(
            kept_failing
                .iter()
                .any(|entry| entry.as_str() == Some(id.as_str())),
            "excluded ID {id} must stay in judged.failing for replay parity"
        );
    }
    assert!(
        fail_res
            .observations()
            .iter()
            .any(|fact| fact.key == "users-not-listed"),
        "trimmed export must include one users-not-listed observation with the count left out"
    );
    assert_offline_replay_matches(&huge_failing);

    // 3,000 non-excluded 24-char missing-MFA IDs + 2 excluded failing IDs:
    // excluded failing IDs must NOT cause a false Failed, and missingMfaOmitted preserves
    // InsufficientEvidence while fitting within portable::MAX_BYTES.
    let mut huge_missing = passing_provider_inputs();
    huge_missing.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: excluded_ids.clone(),
            },
        )
        .into_vec();
    for id in &excluded_ids {
        huge_missing.users.push(active_user(
            id,
            &format!("{id}@northwind.example"),
            mfa_off(),
            Some(false),
        ));
    }
    for i in 0..3_000 {
        let id = format!("6f1a2b3c4d5e6f7a8b9c{i:04}");
        huge_missing.users.push(active_user(
            &id,
            &format!("missing{i:04}@northwind.example"),
            None,
            None,
        ));
    }

    let missing_res = &rules::evaluate_all(WORKSPACE, &huge_missing)[1];
    assert_eq!(missing_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert!(portable::fits(WORKSPACE, missing_res));
    let missing_bundle = portable::export(WORKSPACE, missing_res).unwrap();
    let missing_bytes = serde_json::to_vec(&missing_bundle).unwrap();
    let missing_digest = format!("sha256:{}", sha256_hex(&missing_bytes));
    let verified_missing =
        portable::verify_judged(missing_bytes.as_slice(), &missing_digest, RULES, &JUDGES)
            .expect("portable::verify_judged must accept trimmed 3,000-missing-MFA bundle");
    assert_eq!(
        verified_missing.outcome,
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(missing_bundle.record["judged"]["failingOmitted"], json!(0));
    assert!(
        missing_bundle.record["judged"]["missingMfaOmitted"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_offline_replay_matches(&huge_missing);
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
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(unset_res.blocking_settings(), &[LEAVER_GRACE_DAYS.key]);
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

    // Enabled true + probe not run (None, None) -> InsufficientEvidence + incomplete coverage.
    let mut on_skipped = passing_provider_inputs();
    on_skipped.insights_event_count = None;
    on_skipped.insights_error = None;
    let on_skipped_res = &rules::evaluate_all(WORKSPACE, &on_skipped)[3];
    assert_eq!(
        on_skipped_res.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        on_skipped_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        on_skipped_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        on_skipped_res
            .observations()
            .iter()
            .any(|fact| fact.key == "evidence-gap-directory-insights-probe")
    );
    assert_offline_replay_matches(&on_skipped);

    // Offline replay rejects a Passed bundle with probeStatus: "skipped" even with recomputed check_id.
    let forged_skipped = readdressed_bundle(pass_res, |record| {
        record["judged"]["probeStatus"] = json!("skipped");
        record["judged"]["probeEventCount"] = json!(null);
    });
    assert!(forged_skipped.replay_judged(RULES, &JUDGES).is_err());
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

    // Sanity check: readdressed_bundle produces a valid check_id when no judged field changes.
    let results = rules::evaluate_all(WORKSPACE, &inputs);
    let admin_result = &results[0];
    let users_result = &results[1];
    let di_result = &results[3];
    assert!(
        readdressed_bundle(admin_result, |_| {})
            .replay_judged(RULES, &JUDGES)
            .is_ok()
    );

    // Tampered AdminMfaJudged count mismatch WITH recomputed check_id reaches judge_admin_mfa
    // and is rejected by AdminMfaJudged::consistent().
    let tampered_admin_counts = readdressed_bundle(admin_result, |record| {
        record["judged"]["activeAdminsTotal"] = json!(99);
    });
    assert!(tampered_admin_counts.replay_judged(RULES, &JUDGES).is_err());

    // Forged single-org Passed bundle WITH recomputed check_id reaches judge_admin_mfa and is
    // rejected because a single-org tenant can never pass on requireAdminMFA alone.
    let forged_single_org_pass = readdressed_bundle(admin_result, |record| {
        record["judged"] = json!({
            "requireAdminMfa": true,
            "providerTenant": false,
            "activeAdminsTotal": 0,
            "activeAdminsWithMfa": 0,
            "activeAdminsWithoutMfa": 0,
            "activeAdminsUnknownMfa": 0,
            "adminListingComplete": false
        });
    });
    assert!(
        forged_single_org_pass
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Direct judge_admin_mfa assertions for both tampered payloads.
    let judge_admin = JUDGES.iter().find(|j| j.rule_id == ADMIN_MFA.id).unwrap();
    let bad_admin_counts = json!({
        "requireAdminMfa": true,
        "providerTenant": true,
        "activeAdminsTotal": 99,
        "activeAdminsWithMfa": 1,
        "activeAdminsWithoutMfa": 0,
        "activeAdminsUnknownMfa": 0,
        "adminListingComplete": true
    });
    assert!(
        (judge_admin.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &bad_admin_counts,
            finished_at: inputs.observed_at,
        })
        .is_none()
    );
    let single_org_flag_only = json!({
        "requireAdminMfa": true,
        "providerTenant": false,
        "activeAdminsTotal": 0,
        "activeAdminsWithMfa": 0,
        "activeAdminsWithoutMfa": 0,
        "activeAdminsUnknownMfa": 0,
        "adminListingComplete": false
    });
    assert_eq!(
        (judge_admin.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &single_org_flag_only,
            finished_at: inputs.observed_at,
        }),
        Some(ContractOutcome::InsufficientEvidence)
    );

    // Tampered UsersMfaJudged: invalid IDs, whitespace-padded IDs, and inconsistent omitted
    // totals are rejected both directly and via recomputed check_id replay.
    let judge_users = JUDGES
        .iter()
        .find(|j| j.rule_id == USERS_MFA_CONFIGURED.id)
        .unwrap();
    for bad_users in [
        json!({
            "listed": 2,
            "configured": 1,
            "failing": ["bad id with spaces"],
            "missingMfa": []
        }),
        json!({
            "listed": 2,
            "configured": 1,
            "failing": [" usr-1 "],
            "missingMfa": []
        }),
        json!({
            "listed": 10,
            "configured": 5,
            "failing": [],
            "failingOmitted": 6,
            "missingMfa": [],
            "missingMfaOmitted": 0
        }),
    ] {
        assert!(
            (judge_users.judge)(&portable::Judged {
                settings: Settings::defaults(USERS_MFA_PARAMETERS.parameters),
                judged: &bad_users,
                finished_at: inputs.observed_at,
            })
            .is_none(),
            "judge_users_mfa must reject {bad_users}"
        );
    }
    let whitespace_id_bundle = readdressed_bundle(users_result, |record| {
        record["judged"]["failing"] = json!([" usr-1 "]);
        record["outcome"] = json!("failed");
    });
    assert!(whitespace_id_bundle.replay_judged(RULES, &JUDGES).is_err());
    let forged_omitted_pass = readdressed_bundle(users_result, |record| {
        record["judged"]["failingOmitted"] = json!(1);
    });
    assert!(forged_omitted_pass.replay_judged(RULES, &JUDGES).is_err());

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

    // Tampered DirectoryInsightsJudged: probeStatus ok without count rejected; probeStatus skipped
    // returns InsufficientEvidence and cannot replay a Passed bundle.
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
    let skipped_di = json!({
        "orgReadable": true,
        "enabled": true,
        "probeStatus": "skipped",
        "probeEventCount": null
    });
    assert_eq!(
        (judge_di.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &skipped_di,
            finished_at: inputs.observed_at,
        }),
        Some(ContractOutcome::InsufficientEvidence)
    );
    let forged_skipped_di = readdressed_bundle(di_result, |record| {
        record["judged"]["probeStatus"] = json!("skipped");
        record["judged"]["probeEventCount"] = json!(null);
    });
    assert!(forged_skipped_di.replay_judged(RULES, &JUDGES).is_err());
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
        fake.insights_origin.clone(),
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

#[test]
fn run_complete_ignores_by_design_single_org_and_missing_hr_gaps_but_flags_source_errors() {
    // Healthy single-org tenant with no HR connector: run is complete while per-check coverage
    // remains Partial on admin-mfa and Unknown on leavers-suspended.
    let mut single_org_no_hr = passing_provider_inputs();
    single_org_no_hr.provider_id = None;
    single_org_no_hr.administrators = None;
    single_org_no_hr.hr_roster = None;
    assert!(schedule::run_complete(&single_org_no_hr, None));
    let results = rules::evaluate_all(WORKSPACE, &single_org_no_hr);
    assert_eq!(
        results[0].collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        results[1].collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(
        results[2].collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        results[3].collection().coverage.state(),
        CoverageState::Complete
    );

    // Healthy single-org tenant with an incomplete HR roster is also complete at the run level.
    let mut incomplete_hr = single_org_no_hr.clone();
    incomplete_hr.hr_roster = Some(roster(false, Vec::new()));
    assert!(schedule::run_complete(&incomplete_hr, None));

    // Healthy provider (MSP) tenant with no HR connector is complete at the run level.
    let mut provider_no_hr = passing_provider_inputs();
    provider_no_hr.hr_roster = None;
    assert!(schedule::run_complete(&provider_no_hr, None));

    // Any top-level run failure marks the run incomplete.
    for failure in [
        Failure::KeyUnreadable,
        Failure::KeyRefused,
        Failure::Unavailable,
    ] {
        assert!(!schedule::run_complete(&single_org_no_hr, Some(failure)));
    }

    // Any JumpCloud API read error (or skipped probe / missing provider admin listing) marks the
    // run incomplete.
    let mut org_err = single_org_no_hr.clone();
    org_err.organization_error = Some(SourceError::ScopeDenied);
    assert!(!schedule::run_complete(&org_err, None));

    let mut admin_err = passing_provider_inputs();
    admin_err.administrators_error = Some(SourceError::ScopeDenied);
    assert!(!schedule::run_complete(&admin_err, None));

    let mut users_err = single_org_no_hr.clone();
    users_err.users_error = Some(SourceError::PaginationGap);
    assert!(!schedule::run_complete(&users_err, None));

    let mut insights_402 = single_org_no_hr.clone();
    insights_402.insights_event_count = None;
    insights_402.insights_error = Some(SourceError::PaymentRequired);
    assert!(!schedule::run_complete(&insights_402, None));

    let mut insights_skipped = single_org_no_hr.clone();
    insights_skipped.insights_event_count = None;
    assert!(!schedule::run_complete(&insights_skipped, None));

    let mut systems_err = single_org_no_hr.clone();
    systems_err.systems_error = Some(SourceError::ScopeDenied);
    assert!(!schedule::run_complete(&systems_err, None));

    let mut de_402 = single_org_no_hr.clone();
    de_402.disk_encryption_error = Some(SourceError::PaymentRequired);
    assert!(!schedule::run_complete(&de_402, None));

    let mut bl_err = single_org_no_hr.clone();
    bl_err.bitlocker_error = Some(SourceError::PaginationGap);
    assert!(!schedule::run_complete(&bl_err, None));

    // Unset max_days_since_last_checkin stays complete at the run level while the disk encryption
    // check records SettingNotSet.
    let mut unset_checkin = single_org_no_hr;
    unset_checkin.disk_encryption_settings =
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters).into_vec();
    assert!(schedule::run_complete(&unset_checkin, None));
    let unset_res = &rules::evaluate_all(WORKSPACE, &unset_checkin)[4];
    assert_eq!(unset_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
}

#[test]
fn bounded_org_name_respects_migration_char_limit_utf8_and_org_id_fallback() {
    let ascii_over = "N".repeat(store::MAX_ORG_NAME_CHARS + 44);
    let bounded_ascii = store::bounded_org_name(&ascii_over, ORG_ID);
    assert_eq!(bounded_ascii.chars().count(), store::MAX_ORG_NAME_CHARS);

    // PostgreSQL `length(org_name)` counts characters, not bytes; slicing must stay on char
    // boundaries and cap at 256 Unicode scalar values.
    let utf8_over = "Ü".repeat(store::MAX_ORG_NAME_CHARS + 12);
    let bounded_utf8 = store::bounded_org_name(&utf8_over, ORG_ID);
    assert_eq!(bounded_utf8.chars().count(), store::MAX_ORG_NAME_CHARS);
    assert!(bounded_utf8.len() > store::MAX_ORG_NAME_CHARS);

    // Trailing spaces at the truncation boundary are trimmed cleanly.
    let padded_boundary = format!("{}   tail", "A".repeat(store::MAX_ORG_NAME_CHARS - 1));
    assert_eq!(
        store::bounded_org_name(&padded_boundary, ORG_ID),
        "A".repeat(store::MAX_ORG_NAME_CHARS - 1)
    );

    // Blank displayName falls back to org_id.
    assert_eq!(store::bounded_org_name("   \t\n ", ORG_ID), ORG_ID);
}

#[tokio::test]
async fn observe_provider_connection_counts_administrators_endpoint_in_failure_classification() {
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        fake.insights_origin.clone(),
        key_file,
    );
    let api_key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    let org_path = format!("/api/organizations/{ORG_ID}");
    let admins_path =
        format!("/api/v2/providers/{PROVIDER_ID}/administrators?limit=100&skip=0&sort=id");
    let users_path = "/api/systemusers?limit=100&skip=0&sort=_id";
    let insights_path = "/insights/directory/v1/events/count";
    let systems_path = "/api/systems?limit=100&skip=0&sort=_id";
    let disk_enc_path = format!(
        "/api/v2/systeminsights/disk_encryption?limit={SYSTEM_INSIGHTS_PAGE_LIMIT}&skip=0&sort={DISK_ENCRYPTION_SORT}"
    );
    let bitlocker_path = format!(
        "/api/v2/systeminsights/bitlocker_info?limit={SYSTEM_INSIGHTS_PAGE_LIMIT}&skip=0&sort={BITLOCKER_SORT}"
    );

    // 1. Provider tenant where org, users, insights, and MDM endpoints return 503 Unavailable,
    //    while provider administrators returns 401 Authentication: must classify as KeyRefused ->
    //    Revoked, never masked as Failure::Unavailable -> Degraded(SourceUnavailable).
    fake.set(&org_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(&admins_path, Reply::status(StatusCode::UNAUTHORIZED));
    fake.set(users_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        insights_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(systems_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        &disk_enc_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(
        &bitlocker_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    let auth_failure = schedule::observe(
        &config,
        ORG_ID,
        ORG_NAME,
        true,
        Some(PROVIDER_ID),
        Some(api_key.clone()),
        None,
        Settings::defaults(USERS_MFA_PARAMETERS.parameters),
        Settings::defaults(LEAVERS_PARAMETERS.parameters),
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters),
        deadline,
    )
    .await;
    assert_eq!(auth_failure.failure, Some(Failure::KeyRefused));
    assert_eq!(
        auth_failure.health,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );
    assert!(!schedule::run_complete(
        &auth_failure.inputs,
        auth_failure.failure
    ));

    // 2. Provider tenant where org, users, insights, and MDM return 503 Unavailable, while
    //    provider administrators succeeds with HTTP 200 and an empty roster: an error-free
    //    administrators read counts as answered so failure stays None and providers.readonly stays
    //    granted.
    fake.set(&org_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        &admins_path,
        Reply::ok(json!({ "totalCount": 0, "results": [] })),
    );
    fake.set(users_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        insights_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(systems_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        &disk_enc_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(
        &bitlocker_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    let empty_admins_ok = schedule::observe(
        &config,
        ORG_ID,
        ORG_NAME,
        true,
        Some(PROVIDER_ID),
        Some(api_key.clone()),
        None,
        Settings::defaults(USERS_MFA_PARAMETERS.parameters),
        Settings::defaults(LEAVERS_PARAMETERS.parameters),
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters),
        deadline,
    )
    .await;
    assert_eq!(empty_admins_ok.failure, None);
    assert_eq!(
        empty_admins_ok.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        }
    );
    assert!(!schedule::run_complete(
        &empty_admins_ok.inputs,
        empty_admins_ok.failure
    ));
    let grants = rules::scope_grants(&empty_admins_ok.inputs);
    assert!(
        grants.contains(&(PROVIDERS_SCOPE, Some(true))),
        "expected providers.readonly to be reported granted, got {grants:?}"
    );

    // 3. Provider tenant where all endpoints return 503 Unavailable: failure is Unavailable.
    fake.set(&org_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(&admins_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(users_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        insights_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(systems_path, Reply::status(StatusCode::SERVICE_UNAVAILABLE));
    fake.set(
        &disk_enc_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    fake.set(
        &bitlocker_path,
        Reply::status(StatusCode::SERVICE_UNAVAILABLE),
    );
    let all_unavailable = schedule::observe(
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
    assert_eq!(all_unavailable.failure, Some(Failure::Unavailable));
    assert_eq!(
        all_unavailable.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        }
    );
}

// ============================================================================
// Behaviour tests for F-01, F-24, F-25, F-26, F-27, F-28
// ============================================================================

#[tokio::test]
async fn client_retries_429_without_retry_after_with_exponential_backoff() {
    let fake = FakeJumpCloud::start().await;
    let unit = Duration::from_millis(5);
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone())
        .unwrap()
        .with_backoff_unit(unit);
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let org_path = format!("/api/organizations/{ORG_ID}");
    let insights_path = "/insights/directory/v1/events/count";

    // 1. Transient HTTP 429 WITHOUT Retry-After recovers on retry for both GET and POST.
    fake.set_sequence(
        &org_path,
        vec![
            Reply::status(StatusCode::TOO_MANY_REQUESTS),
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": ORG_NAME,
                "settings": { "requireAdminMFA": true }
            })),
        ],
    );
    let started = std::time::Instant::now();
    let org = client
        .get_organization(&key, ORG_ID, None, Instant::now() + Duration::from_secs(10))
        .await
        .expect("GET must retry HTTP 429 without Retry-After and succeed");
    assert_eq!(org.id, ORG_ID);
    assert!(started.elapsed() >= unit);
    assert_eq!(
        fake.api_hits()
            .iter()
            .filter(|hit| hit.as_str() == org_path.as_str())
            .count(),
        2
    );

    fake.set_sequence(
        insights_path,
        vec![
            Reply::status(StatusCode::TOO_MANY_REQUESTS),
            Reply::ok(json!({ "count": 11 })),
        ],
    );
    let started = std::time::Instant::now();
    let probe = client
        .probe_directory_insights(
            &key,
            None,
            Utc::now(),
            Instant::now() + Duration::from_secs(10),
        )
        .await;
    assert_eq!(probe.error, None);
    assert_eq!(probe.event_count, Some(11));
    assert!(started.elapsed() >= unit);
    assert_eq!(fake.insights_hits().len(), 2);

    // 2. Unreadable Retry-After also falls back to exponential backoff and recovers.
    let api_hits_before = fake.api_hits().len();
    fake.set_sequence(
        &org_path,
        vec![
            Reply::status(StatusCode::TOO_MANY_REQUESTS).with_header("Retry-After", "not-a-date"),
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": ORG_NAME,
                "settings": { "requireAdminMFA": true }
            })),
        ],
    );
    let org_unreadable = client
        .get_organization(&key, ORG_ID, None, Instant::now() + Duration::from_secs(10))
        .await
        .expect("GET must retry HTTP 429 with unreadable Retry-After");
    assert_eq!(org_unreadable.id, ORG_ID);
    assert_eq!(fake.api_hits().len() - api_hits_before, 2);

    // 3. Persistent HTTP 429 without Retry-After uses doubling backoff and stops at
    //    BACKOFF_DOUBLINGS + 1 retries (BACKOFF_DOUBLINGS + 2 total hits) on both GET and POST.
    let steps: u32 = (0..=BACKOFF_DOUBLINGS).map(|step| 2u32.pow(step)).sum();
    let api_hits_before = fake.api_hits().len();
    fake.set(&org_path, Reply::status(StatusCode::TOO_MANY_REQUESTS));
    let started = std::time::Instant::now();
    let get_err = client
        .get_organization(&key, ORG_ID, None, Instant::now() + Duration::from_secs(10))
        .await
        .unwrap_err();
    assert_eq!(get_err, SourceError::RateLimited);
    assert_eq!(
        fake.api_hits().len() - api_hits_before,
        BACKOFF_DOUBLINGS as usize + 2
    );
    assert!(started.elapsed() >= unit * steps);

    let insights_hits_before = fake.insights_hits().len();
    fake.set(insights_path, Reply::status(StatusCode::TOO_MANY_REQUESTS));
    let started = std::time::Instant::now();
    let post_probe = client
        .probe_directory_insights(
            &key,
            None,
            Utc::now(),
            Instant::now() + Duration::from_secs(10),
        )
        .await;
    assert_eq!(post_probe.error, Some(SourceError::RateLimited));
    assert_eq!(
        fake.insights_hits().len() - insights_hits_before,
        BACKOFF_DOUBLINGS as usize + 2
    );
    assert!(started.elapsed() >= unit * steps);

    // 4. Tight deadline cuts persistent no-Retry-After 429 retries short and still reports
    //    RateLimited (never Unavailable).
    let insights_hits_before = fake.insights_hits().len();
    let tight_probe = client
        .probe_directory_insights(
            &key,
            None,
            Utc::now(),
            Instant::now() + Duration::from_millis(25),
        )
        .await;
    assert_eq!(tight_probe.error, Some(SourceError::RateLimited));
    assert!(
        fake.insights_hits().len() - insights_hits_before < BACKOFF_DOUBLINGS as usize + 2,
        "tight deadline must cut no-Retry-After 429 backoff short"
    );
}

#[test]
fn admin_mfa_observation_describes_global_mfa_requirement_and_google_sign_in_caveat() {
    let inputs = passing_provider_inputs();
    let admin = &rules::evaluate_all(WORKSPACE, &inputs)[0];
    let obs = admin
        .observations()
        .iter()
        .find(|fact| fact.key == "organization-require-admin-mfa")
        .expect("organization-require-admin-mfa observation must be present");

    assert!(
        !obs.detail.contains("no description") && !obs.detail.contains("confirm on a live tenant"),
        "placeholder OpenAPI wording must be removed: {}",
        obs.detail
    );
    assert!(
        obs.detail.contains("Settings > Security > Admin Accounts")
            && obs.detail.contains("Global MFA Requirement")
            && obs.detail.contains("Google"),
        "observation must describe Global MFA Requirement and disclose Sign in with Google: {}",
        obs.detail
    );
    assert!(
        ADMIN_MFA.statement.contains("Google")
            && CATALOG[0].versions[0].checks.contains("Google")
            && CATALOG[0].how_to_fix.contains("Read Only")
            && CATALOG[0].how_to_fix.contains("Custom Admin Role"),
        "admin-mfa catalog metadata must disclose Sign in with Google and documented admin roles"
    );
}

#[test]
fn users_mfa_requires_user_portal_mfa_and_preserves_v1_offline_replay() {
    assert_eq!(
        USERS_MFA_CONFIGURED.version,
        "jumpcloud.users-mfa-configured@2"
    );
    assert_eq!(
        USERS_MFA_CONFIGURED_V1.version,
        "jumpcloud.users-mfa-configured@1"
    );
    assert_eq!(V1_RULES, [USERS_MFA_CONFIGURED_V1]);

    // Catalog lists @2 first, retains @1 second, and discloses CAP/SMS/role boundaries.
    let users_catalog = &CATALOG[1];
    assert_eq!(users_catalog.rule.version, USERS_MFA_CONFIGURED.version);
    assert_eq!(users_catalog.versions.len(), 2);
    assert_eq!(
        users_catalog.versions[0].version,
        USERS_MFA_CONFIGURED.version
    );
    assert_eq!(
        users_catalog.versions[1].version,
        USERS_MFA_CONFIGURED_V1.version
    );
    assert!(
        users_catalog.versions[0]
            .checks
            .contains("Conditional Access Policies")
            && users_catalog.versions[0].checks.contains("SMS")
            && users_catalog.how_to_fix.contains("Read Only")
            && users_catalog.how_to_fix.contains("Custom Admin Role")
    );
    assert!(
        CATALOG[3].how_to_fix.contains("package plan")
            && CATALOG[3].how_to_fix.contains("Read Only")
            && CATALOG[3].versions[0].checks.contains("package plan")
    );

    // 1. Active user with mfa.configured=true + enable_user_portal_multifactor=true -> Passed (@2).
    let passing = passing_provider_inputs();
    let pass_res = &rules::evaluate_all(WORKSPACE, &passing)[1];
    assert_eq!(
        pass_res.collection().rule.version,
        USERS_MFA_CONFIGURED.version
    );
    assert_eq!(pass_res.outcome(), ContractOutcome::Passed);
    assert_offline_replay_matches(&passing);

    // 2. Active user with mfa.configured=true + enable_user_portal_multifactor=false -> Failed.
    let mut portal_false = passing_provider_inputs();
    let mut user_no_portal = active_user(
        "usr-no-portal-mfa",
        "noportal@northwind.example",
        mfa_ok(),
        Some(true),
    );
    user_no_portal.enable_user_portal_multifactor = Some(false);
    portal_false.users.push(user_no_portal);

    let portal_false_res = &rules::evaluate_all(WORKSPACE, &portal_false)[1];
    assert_eq!(portal_false_res.outcome(), ContractOutcome::Failed);
    let portal_false_obs = portal_false_res
        .observations()
        .iter()
        .find(|fact| fact.key == "failing-user-usr-no-portal-mfa")
        .expect("failing observation must be recorded for enable_user_portal_multifactor=false");
    assert!(
        portal_false_obs
            .detail
            .contains("enable_user_portal_multifactor=false")
            && portal_false_obs
                .detail
                .contains("Conditional Access Policies"),
        "portal MFA failure observation must name field and CAP caveat: {}",
        portal_false_obs.detail
    );
    assert_offline_replay_matches(&portal_false);

    // 3. TOTP-only user (mfa absent, totp_enabled=true) with portal MFA false also fails
    //    without claiming MFA is configured.
    let mut totp_no_portal = passing_provider_inputs();
    let mut totp_user = active_user(
        "usr-totp-no-portal",
        "totp-noportal@northwind.example",
        None,
        Some(true),
    );
    totp_user.enable_user_portal_multifactor = Some(false);
    totp_no_portal.users = vec![totp_user];
    let totp_no_portal_res = &rules::evaluate_all(WORKSPACE, &totp_no_portal)[1];
    assert_eq!(totp_no_portal_res.outcome(), ContractOutcome::Failed);
    let totp_no_portal_obs = totp_no_portal_res
        .observations()
        .iter()
        .find(|fact| fact.key == "failing-user-usr-totp-no-portal")
        .expect("failing observation must be recorded for TOTP-only portal MFA failure");
    assert!(
        totp_no_portal_obs
            .detail
            .contains("enable_user_portal_multifactor=false")
            && !totp_no_portal_obs.detail.contains("with MFA configured"),
        "absent-mfa portal failure must not claim MFA configured: {}",
        totp_no_portal_obs.detail
    );
    assert_offline_replay_matches(&totp_no_portal);

    // 3b. Active user with enable_user_portal_multifactor=false fails @2 even when `mfa` or
    //     `mfa.configured` is absent (without claiming MFA configured), while @1 replay stays
    //     InsufficientEvidence.
    for (user_id, email, mfa) in [
        ("usr-no-mfa", "nomfa@northwind.example", None),
        (
            "usr-no-configured",
            "noconf@northwind.example",
            Some(UserMfa {
                configured: None,
                exclusion: Some(false),
                exclusion_until: None,
                exclusion_days: None,
            }),
        ),
    ] {
        let mut absent_mfa_portal_false = passing_provider_inputs();
        let mut user = active_user(user_id, email, mfa, Some(false));
        user.enable_user_portal_multifactor = Some(false);
        absent_mfa_portal_false.users = vec![user];

        let v2_res = &rules::evaluate_all(WORKSPACE, &absent_mfa_portal_false)[1];
        assert_eq!(v2_res.outcome(), ContractOutcome::Failed, "{user_id}");
        let failing_key = format!("failing-user-{user_id}");
        let obs = v2_res
            .observations()
            .iter()
            .find(|fact| fact.key == failing_key)
            .expect("failing observation must be recorded for portal MFA failure");
        assert!(
            obs.detail.contains("enable_user_portal_multifactor=false")
                && !obs.detail.contains("with MFA configured"),
            "absent-mfa portal failure must name field without claiming MFA configured: {}",
            obs.detail
        );
        assert_offline_replay_matches(&absent_mfa_portal_false);

        let mut v1_results = rules::evaluate_all(WORKSPACE, &absent_mfa_portal_false);
        v1_results[1] = rules::users_mfa_result_v1(WORKSPACE, &absent_mfa_portal_false);
        assert_eq!(
            v1_results[1].outcome(),
            ContractOutcome::InsufficientEvidence,
            "{user_id}"
        );
        let detail = rules::assess_disk_encryption(&absent_mfa_portal_false);
        let v1_receipt = Receipt {
            receipt_version: rules::RECEIPT_VERSION.to_owned(),
            inputs: absent_mfa_portal_false,
            assessment: rules::assessment_from_results(&v1_results, detail),
        };
        assert_eq!(
            v1_receipt.assessment.users_mfa.outcome,
            Outcome::InsufficientEvidence,
            "{user_id}"
        );
        assert_eq!(
            v1_receipt.replay(WORKSPACE).as_ref(),
            Some(&v1_receipt.assessment),
            "@1 receipt must preserve InsufficientEvidence for {user_id}"
        );
    }

    // 4. Listing the portal-MFA-failing user in excluded_accounts -> Passed.
    let mut portal_false_excluded = portal_false.clone();
    portal_false_excluded.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: vec!["usr-no-portal-mfa".to_owned()],
            },
        )
        .into_vec();
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &portal_false_excluded)[1].outcome(),
        ContractOutcome::Passed
    );
    assert_offline_replay_matches(&portal_false_excluded);

    // 5. Active user with mfa.configured=true + enable_user_portal_multifactor=None ->
    //    InsufficientEvidence (SourceUnavailable), and excludable via excluded_accounts.
    let mut portal_none = passing_provider_inputs();
    let mut user_portal_none = active_user(
        "usr-portal-none",
        "portalnone@northwind.example",
        mfa_ok(),
        Some(true),
    );
    user_portal_none.enable_user_portal_multifactor = None;
    portal_none.users.push(user_portal_none);

    let portal_none_res = &rules::evaluate_all(WORKSPACE, &portal_none)[1];
    assert_eq!(
        portal_none_res.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        portal_none_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        portal_none_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_offline_replay_matches(&portal_none);

    let mut portal_none_excluded = portal_none.clone();
    portal_none_excluded.users_mfa_settings = Settings::defaults(USERS_MFA_PARAMETERS.parameters)
        .with(
            EXCLUDED_ACCOUNTS.key,
            Value::Names {
                names: vec!["usr-portal-none".to_owned()],
            },
        )
        .into_vec();
    let portal_none_excl_res = &rules::evaluate_all(WORKSPACE, &portal_none_excluded)[1];
    assert_eq!(portal_none_excl_res.outcome(), ContractOutcome::Passed);
    let portal_none_excl_bundle = portable::export(WORKSPACE, portal_none_excl_res).unwrap();
    assert_eq!(
        portal_none_excl_bundle.record["judged"]["missingMfa"],
        json!(["usr-portal-none"])
    );
    assert_offline_replay_matches(&portal_none_excluded);

    // 6. Historical @1 Receipt::replay() preserves @1 outcomes when enable_user_portal_multifactor
    //    is false or absent, while an unknown users_mfa rule_version returns None.
    for historical_inputs in [&portal_false, &portal_none] {
        let mut results = rules::evaluate_all(WORKSPACE, historical_inputs);
        results[1] = rules::users_mfa_result_v1(WORKSPACE, historical_inputs);
        assert_eq!(
            results[1].collection().rule.version,
            USERS_MFA_CONFIGURED_V1.version
        );
        assert_eq!(results[1].outcome(), ContractOutcome::Passed);

        let detail = rules::assess_disk_encryption(historical_inputs);
        let mut v1_receipt = Receipt {
            receipt_version: rules::RECEIPT_VERSION.to_owned(),
            inputs: historical_inputs.clone(),
            assessment: rules::assessment_from_results(&results, detail),
        };
        assert_eq!(
            v1_receipt.assessment.users_mfa.rule_version,
            USERS_MFA_CONFIGURED_V1.version
        );
        assert_eq!(v1_receipt.assessment.users_mfa.outcome, Outcome::Passed);
        assert_eq!(
            v1_receipt.replay(WORKSPACE).as_ref(),
            Some(&v1_receipt.assessment),
            "historical @1 receipt must replay with @1 Passed semantics"
        );

        v1_receipt.assessment.users_mfa.rule_version =
            "jumpcloud.users-mfa-configured@999".to_owned();
        assert!(
            v1_receipt.replay(WORKSPACE).is_none(),
            "unknown users_mfa rule_version must return None on Receipt::replay()"
        );
    }

    // 7. Offline portable bundle replay accepts both @1 and @2 bundles with RULES + V1_RULES + JUDGES.
    let all_rules: Vec<_> = RULES.into_iter().chain(V1_RULES).collect();
    let v1_res = rules::users_mfa_result_v1(WORKSPACE, &portal_false);
    let v1_bundle = portable::export(WORKSPACE, &v1_res).expect("export @1 bundle");
    let v1_verified = v1_bundle
        .replay_judged(all_rules.iter().copied(), &JUDGES)
        .expect("@1 bundle must replay offline");
    assert_eq!(v1_verified.outcome, ContractOutcome::Passed);

    let v2_bundle = portable::export(WORKSPACE, portal_false_res).expect("export @2 bundle");
    let v2_verified = v2_bundle
        .replay_judged(all_rules.iter().copied(), &JUDGES)
        .expect("@2 bundle must replay offline");
    assert_eq!(v2_verified.outcome, ContractOutcome::Failed);
}

// ============================================================================
// Rule 5: jumpcloud.disk-encryption (IAN-562) & shared device_rosters
// ============================================================================

#[tokio::test]
async fn client_paginates_systems_and_system_insights_with_composite_dedup_and_402_403_401() {
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let trap = FakeJumpCloud::start().await;
    let client = JumpCloud::new(fake.origin.clone(), fake.insights_origin.clone()).unwrap();
    let key = ApiKey::parse(SYNTHETIC_API_KEY).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);

    // 1. /api/systems: multi-page pagination (100 + 3), exact multiple (100 then []),
    //    totalCount shortfall -> PaginationGap, repeated full page -> PaginationGap,
    //    conflicting _id/id -> InvalidResponse, redirect refused without leaking x-api-key.
    let make_sys = |i: usize| {
        json!({
            "_id": format!("sys-{i:03}"),
            "hostname": format!("host-{i:03}.northwind.example"),
            "displayName": format!("Host {i:03}"),
            "serialNumber": format!("SN{i:06}"),
            "os": "Mac OS X",
            "version": "15.1",
            "active": i.is_multiple_of(2),
            "lastContact": "2026-12-07T09:00:00Z",
            "fde": { "active": true, "keyPresent": true }
        })
    };
    let s1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_sys).collect();
    let s2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 3).map(make_sys).collect();
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT + 3, "results": s1 })),
    );
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT + 3, "results": s2 })),
    );
    let systems = client.list_systems(&key, Some(ORG_ID), deadline).await;
    assert_eq!(systems.error, None);
    assert_eq!(systems.items.len(), MAX_PAGE_LIMIT + 3);
    assert_eq!(systems.items[1].active, Some(false));

    // Exact multiple of 100 terminates cleanly on empty trailing page.
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT, "results": s1 })),
    );
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT, "results": [] })),
    );
    let exact = client.list_systems(&key, Some(ORG_ID), deadline).await;
    assert_eq!(exact.error, None);
    assert_eq!(exact.items.len(), MAX_PAGE_LIMIT);

    // totalCount shortfall on short page -> PaginationGap.
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "totalCount": 5, "results": [make_sys(0), make_sys(1)] })),
    );
    let short = client.list_systems(&key, Some(ORG_ID), deadline).await;
    assert_eq!(short.error, Some(SourceError::PaginationGap));
    assert_eq!(short.items.len(), 2);

    // Repeated full page -> PaginationGap.
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT * 2, "results": s1 })),
    );
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort=_id"),
        Reply::ok(json!({ "totalCount": MAX_PAGE_LIMIT * 2, "results": s1 })),
    );
    let looped = client.list_systems(&key, Some(ORG_ID), deadline).await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));
    assert_eq!(looped.items.len(), MAX_PAGE_LIMIT);

    // 302 redirect on /api/systems never forwards x-api-key off-origin.
    fake.set(
        &format!("/api/systems?limit={MAX_PAGE_LIMIT}&skip=0&sort=_id"),
        Reply::redirect(StatusCode::FOUND, &format!("{}api/systems", trap.origin)),
    );
    let redir = client.list_systems(&key, Some(ORG_ID), deadline).await;
    assert_eq!(redir.error, Some(SourceError::Unavailable));
    assert!(trap.hits().is_empty() && trap.seen_api_keys().is_empty());

    // 2. Default System Insights client requests documented max limit=10000 and composite sort keys.
    let de_default_path = format!(
        "/api/v2/systeminsights/disk_encryption?limit={SYSTEM_INSIGHTS_PAGE_LIMIT}&skip=0&sort={DISK_ENCRYPTION_SORT}"
    );
    let bl_default_path = format!(
        "/api/v2/systeminsights/bitlocker_info?limit={SYSTEM_INSIGHTS_PAGE_LIMIT}&skip=0&sort={BITLOCKER_SORT}"
    );
    assert_eq!(
        de_default_path,
        "/api/v2/systeminsights/disk_encryption?limit=10000&skip=0&sort=system_id,name,uuid"
    );
    assert_eq!(
        bl_default_path,
        "/api/v2/systeminsights/bitlocker_info?limit=10000&skip=0&sort=system_id,device_id,drive_letter,persistent_volume_id"
    );
    fake.set(&de_default_path, Reply::ok(json!([])));
    fake.set(&bl_default_path, Reply::ok(json!([])));
    assert_eq!(
        client
            .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
            .await
            .error,
        None
    );
    assert_eq!(
        client
            .list_system_insights_bitlocker(&key, Some(ORG_ID), deadline)
            .await
            .error,
        None
    );
    let default_hits = fake.hits();
    assert!(default_hits.contains(&de_default_path));
    assert!(default_hits.contains(&bl_default_path));

    // 3. /api/v2/systeminsights/disk_encryption: multi-volume composite dedup (same system_id,
    //    distinct name/uuid), exact multiple, loop guard, HTTP 402 vs 403 vs 401.
    let paged_client = client
        .clone()
        .with_system_insights_page_limit(MAX_PAGE_LIMIT);
    let make_de = |i: usize| {
        json!({
            "system_id": format!("sys-mv-{:02}", i / 2),
            "encrypted": i % 2,
            "encryption_status": if !i.is_multiple_of(2) { "encrypted" } else { "not encrypted" },
            "name": format!("/dev/disk1s{}", i % 2 + 1),
            "type": "APFS Encryption",
            "uuid": format!("uuid-{i:03}"),
            "collection_time": "2026-12-07T09:30:00Z"
        })
    };
    let de1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_de).collect();
    let de2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 2).map(make_de).collect();
    let de_p0 = format!(
        "/api/v2/systeminsights/disk_encryption?limit={MAX_PAGE_LIMIT}&skip=0&sort={DISK_ENCRYPTION_SORT}"
    );
    let de_p1 = format!(
        "/api/v2/systeminsights/disk_encryption?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort={DISK_ENCRYPTION_SORT}"
    );
    fake.set(&de_p0, Reply::ok(json!(de1)));
    fake.set(&de_p1, Reply::ok(json!(de2)));
    let de = paged_client
        .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
        .await;
    assert_eq!(de.error, None);
    assert_eq!(de.items.len(), MAX_PAGE_LIMIT + 2);

    // Exact multiple terminates cleanly on empty page 2.
    fake.set(&de_p1, Reply::ok(json!([])));
    let de_exact = paged_client
        .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
        .await;
    assert_eq!(de_exact.error, None);
    assert_eq!(de_exact.items.len(), MAX_PAGE_LIMIT);

    // Repeated full page -> PaginationGap.
    fake.set(&de_p1, Reply::ok(json!(de1)));
    let de_loop = paged_client
        .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
        .await;
    assert_eq!(de_loop.error, Some(SourceError::PaginationGap));

    // HTTP 402 -> PaymentRequired (distinct from 403 ScopeDenied and 401 Authentication).
    fake.set(&de_p0, Reply::status(StatusCode::PAYMENT_REQUIRED));
    assert_eq!(
        paged_client
            .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
            .await
            .error,
        Some(SourceError::PaymentRequired)
    );
    fake.set(&de_p0, Reply::status(StatusCode::FORBIDDEN));
    assert_eq!(
        paged_client
            .list_system_insights_disk_encryption(&key, Some(ORG_ID), deadline)
            .await
            .error,
        Some(SourceError::ScopeDenied)
    );

    // 4. /api/v2/systeminsights/bitlocker_info: multi-volume composite dedup by
    //    (system_id, device_id, drive_letter, persistent_volume_id), exact multiple, 402 & 403.
    let make_bl = |i: usize| {
        json!({
            "system_id": format!("sys-win-{:02}", i / 2),
            "device_id": format!("dev-{i:03}"),
            "persistent_volume_id": format!("pvid-{i:03}"),
            "drive_letter": if i.is_multiple_of(2) { "C:" } else { "D:" },
            "protection_status": 1,
            "conversion_status": 1,
            "percentage_encrypted": 100,
            "encryption_method": "XTS_AES_256",
            "collection_time": "2026-12-07T09:30:00Z"
        })
    };
    let bl1: Vec<_> = (0..MAX_PAGE_LIMIT).map(make_bl).collect();
    let bl2: Vec<_> = (MAX_PAGE_LIMIT..MAX_PAGE_LIMIT + 2).map(make_bl).collect();
    let bl_p0 = format!(
        "/api/v2/systeminsights/bitlocker_info?limit={MAX_PAGE_LIMIT}&skip=0&sort={BITLOCKER_SORT}"
    );
    let bl_p1 = format!(
        "/api/v2/systeminsights/bitlocker_info?limit={MAX_PAGE_LIMIT}&skip={MAX_PAGE_LIMIT}&sort={BITLOCKER_SORT}"
    );
    fake.set(&bl_p0, Reply::ok(json!(bl1)));
    fake.set(&bl_p1, Reply::ok(json!(bl2)));
    let bl = paged_client
        .list_system_insights_bitlocker(&key, Some(ORG_ID), deadline)
        .await;
    assert_eq!(bl.error, None);
    assert_eq!(bl.items.len(), MAX_PAGE_LIMIT + 2);

    fake.set(&bl_p0, Reply::status(StatusCode::PAYMENT_REQUIRED));
    assert_eq!(
        paged_client
            .list_system_insights_bitlocker(&key, Some(ORG_ID), deadline)
            .await
            .error,
        Some(SourceError::PaymentRequired)
    );

    assert!(
        fake.hits().iter().all(|hit| !hit.contains("fdekey")),
        "client must NEVER request /fdekey recovery keys"
    );
}

#[test]
fn disk_encryption_evaluates_all_standings_multi_volume_sleeping_laptops_and_precedence() {
    let observed_at = fixed_time("2026-12-07T10:00:00Z");
    let recent = fixed_time("2026-12-07T09:00:00Z");
    let exact_boundary = observed_at - chrono::Duration::days(7);
    let just_stale = exact_boundary - chrono::Duration::seconds(1);
    let future_skew = observed_at + chrono::Duration::minutes(10);

    // 1. Passing multi-OS & multi-volume fleet including sleeping laptop (active: false),
    //    macOS APFS helper partition (encrypted: 0) + encrypted data volume (encrypted: 1),
    //    Windows C: encrypted (1, 1) + D: unencrypted (0, 0), Linux /boot (0) + root (1),
    //    non-computer iOS/Android out of scope, and excluded_system_ids.
    let mut passing = passing_provider_inputs();
    passing.systems = vec![
        managed_system(
            "sys-mac-sleeping",
            Some("Mac OS X"),
            Some("C02SLEEP1"),
            Some(false),
            Some(exact_boundary),
            Some(SystemFde {
                active: Some(true),
                key_present: Some(true),
            }),
        ),
        managed_system(
            "sys-win-multi",
            Some("Windows"),
            Some("WINMULTI2"),
            Some(false),
            Some(future_skew),
            Some(SystemFde {
                active: Some(true),
                key_present: Some(true),
            }),
        ),
        managed_system(
            "sys-win-no-c",
            Some("Windows 11"),
            Some("WINNOC3"),
            Some(true),
            Some(recent),
            None,
        ),
        managed_system(
            "sys-linux-boot",
            Some("Ubuntu"),
            Some("LNXBOOT4"),
            Some(false),
            Some(recent),
            None,
        ),
        managed_system(
            "sys-ios-phone",
            Some("iOS"),
            Some("IOS005"),
            Some(true),
            Some(recent),
            None,
        ),
        managed_system(
            "sys-kiosk-excl",
            Some("Windows"),
            Some("KIOSK006"),
            Some(true),
            Some(recent),
            Some(SystemFde {
                active: Some(false),
                key_present: Some(false),
            }),
        ),
    ];
    passing.disk_encryption_volumes = vec![
        de_volume(
            "sys-mac-sleeping",
            "/dev/disk3s2",
            "uuid-preboot",
            Some(0),
            Some("not encrypted"),
        ),
        de_volume(
            "sys-mac-sleeping",
            "/dev/disk3s5",
            "uuid-data",
            Some(1),
            Some("encrypted"),
        ),
        de_volume(
            "sys-linux-boot",
            "/dev/nvme0n1p1",
            "uuid-boot",
            Some(0),
            Some("not encrypted"),
        ),
        de_volume(
            "sys-linux-boot",
            "/dev/mapper/root",
            "uuid-root",
            Some(1),
            Some("encrypted"),
        ),
    ];
    passing.bitlocker_volumes = vec![
        bitlocker_volume("sys-win-multi", Some(" c: "), Some(1), Some(1)),
        bitlocker_volume("sys-win-multi", Some("D:"), Some(0), Some(0)),
        bitlocker_volume("sys-win-no-c", Some("E:"), Some(1), Some(1)),
        bitlocker_volume("sys-win-no-c", Some("F:"), Some(1), Some(1)),
    ];
    passing.disk_encryption_settings = Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
        .with(MAX_DAYS_SINCE_LAST_CHECKIN.key, Value::Days { days: 7 })
        .with(
            EXCLUDED_SYSTEM_IDS.key,
            Value::Names {
                names: vec!["sys-kiosk-excl".to_owned()],
            },
        )
        .into_vec();

    let pass_res = &rules::evaluate_all(WORKSPACE, &passing)[4];
    assert_eq!(pass_res.collection().rule.id, DISK_ENCRYPTION.id);
    assert_eq!(pass_res.outcome(), ContractOutcome::Passed);
    let detail = rules::assess_disk_encryption(&passing);
    assert_eq!(detail.in_scope, 4);
    assert_eq!(detail.encrypted, 4);
    assert_offline_replay_matches(&passing);

    // 2. Sleeping laptop (active: false) with fde.active: false MUST fail (never excluded!).
    let mut sleeping_unencrypted = passing.clone();
    sleeping_unencrypted.systems[0].fde = Some(SystemFde {
        active: Some(false),
        key_present: Some(false),
    });
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &sleeping_unencrypted)[4].outcome(),
        ContractOutcome::Failed
    );
    assert_offline_replay_matches(&sleeping_unencrypted);

    // 3. KeyNotEscrowed (fde.keyPresent: false) -> Failed.
    let mut key_not_escrowed = passing.clone();
    key_not_escrowed.systems[0].fde = Some(SystemFde {
        active: Some(true),
        key_present: Some(false),
    });
    let kne_detail = rules::assess_disk_encryption(&key_not_escrowed);
    assert_eq!(kne_detail.outcome, Outcome::Failed);
    assert_eq!(kne_detail.key_not_escrowed, 1);
    assert_offline_replay_matches(&key_not_escrowed);

    // 4. Windows BitLocker failing states: suspended protection on encrypted drive (0, 1),
    //    unprotected (0, 0) / (0, None), and conversion_status in {0, 3, 5}.
    for (prot, conv) in [
        (Some(0), Some(1)),
        (Some(0), Some(0)),
        (Some(0), None),
        (Some(1), Some(0)),
        (Some(1), Some(3)),
        (Some(1), Some(5)),
    ] {
        let mut win_fail = passing.clone();
        win_fail.bitlocker_volumes = vec![
            bitlocker_volume("sys-win-multi", Some("C:"), prot, conv),
            bitlocker_volume("sys-win-no-c", Some("E:"), Some(1), Some(1)),
        ];
        let detail = rules::assess_disk_encryption(&win_fail);
        assert_eq!(
            detail.outcome,
            Outcome::Failed,
            "Windows BitLocker ({prot:?}, {conv:?}) must fail"
        );
        assert_eq!(detail.not_encrypted, 1);
        assert!(detail.devices.iter().any(|d| {
            d.system_id == "sys-win-multi" && d.standing == DiskEncryptionStanding::NotEncrypted
        }));
        assert_offline_replay_matches(&win_fail);
    }

    // 5. Windows BitLocker in-progress / paused / missing status -> UndecidedState
    //    (InsufficientEvidence), including real WMI protection_status = 0 while encrypting (2)
    //    or encryption-paused (4).
    for (prot, conv) in [
        (Some(0), Some(2)),
        (Some(0), Some(4)),
        (Some(1), Some(2)),
        (Some(1), Some(4)),
        (None, Some(1)),
        (Some(1), None),
    ] {
        let mut win_undecided = passing.clone();
        win_undecided.bitlocker_volumes = vec![
            bitlocker_volume("sys-win-multi", Some("C:"), prot, conv),
            bitlocker_volume("sys-win-no-c", Some("E:"), Some(1), Some(1)),
        ];
        let detail = rules::assess_disk_encryption(&win_undecided);
        assert_eq!(
            detail.outcome,
            Outcome::InsufficientEvidence,
            "Windows BitLocker ({prot:?}, {conv:?}) must be undecided"
        );
        assert_eq!(detail.not_encrypted, 0);
        assert_eq!(detail.undecided, 1);
        assert!(detail.devices.iter().any(|d| {
            d.system_id == "sys-win-multi" && d.standing == DiskEncryptionStanding::UndecidedState
        }));
        assert_offline_replay_matches(&win_undecided);
    }

    // 6. MissingEncryptionReport: absent fde OR empty `"fde": {}` with no System Insights rows
    //    when endpoints completed cleanly -> Failed (never masked as UndecidedState).
    for fde in [
        None,
        Some(SystemFde {
            active: None,
            key_present: None,
        }),
    ] {
        let mut missing_report = passing.clone();
        missing_report.systems.push(managed_system(
            "sys-linux-silent",
            Some("Debian 12"),
            Some("SN-SILENT"),
            Some(true),
            Some(recent),
            fde,
        ));
        let mr_detail = rules::assess_disk_encryption(&missing_report);
        assert_eq!(mr_detail.outcome, Outcome::Failed);
        assert_eq!(mr_detail.missing_encryption_report, 1);
        assert!(mr_detail.devices.iter().any(|d| {
            d.system_id == "sys-linux-silent"
                && d.standing == DiskEncryptionStanding::MissingEncryptionReport
        }));
        assert_offline_replay_matches(&missing_report);
    }

    // 7. MissingFromRoster: System Insights system_id absent from complete /api/systems -> Failed.
    let mut unrostered = passing.clone();
    unrostered.disk_encryption_volumes.push(de_volume(
        "sys-orphan-mac",
        "/dev/disk3s5",
        "uuid-orphan",
        Some(1),
        Some("encrypted"),
    ));
    let ur_detail = rules::assess_disk_encryption(&unrostered);
    assert_eq!(ur_detail.outcome, Outcome::Failed);
    assert_eq!(ur_detail.missing_from_roster, 1);
    assert_offline_replay_matches(&unrostered);

    // 8. MissingSerial on encrypted computer -> InsufficientEvidence,
    //    BUT confirmed NotEncrypted on computer with missing serial -> Failed (precedence!).
    let mut missing_serial_encrypted = passing.clone();
    missing_serial_encrypted.systems[0].serial_number = Some("   ".to_owned());
    let ms_detail = rules::assess_disk_encryption(&missing_serial_encrypted);
    assert_eq!(ms_detail.outcome, Outcome::InsufficientEvidence);
    assert_eq!(ms_detail.undecided, 1);
    assert_offline_replay_matches(&missing_serial_encrypted);

    let mut missing_serial_unencrypted = missing_serial_encrypted.clone();
    missing_serial_unencrypted.systems[0].fde = Some(SystemFde {
        active: Some(false),
        key_present: Some(false),
    });
    let msu_detail = rules::assess_disk_encryption(&missing_serial_unencrypted);
    assert_eq!(msu_detail.outcome, Outcome::Failed);
    assert_eq!(msu_detail.not_encrypted, 1);
    assert_offline_replay_matches(&missing_serial_unencrypted);

    // 9. Stale check-in (1 second past window) -> CheckinStale (InsufficientEvidence).
    let mut stale = passing.clone();
    stale.systems[0].last_contact = Some(just_stale);
    let stale_detail = rules::assess_disk_encryption(&stale);
    assert_eq!(stale_detail.outcome, Outcome::InsufficientEvidence);
    assert!(
        stale_detail
            .devices
            .iter()
            .any(|d| d.system_id == "sys-mac-sleeping"
                && d.standing == DiskEncryptionStanding::CheckinStale)
    );
    assert_offline_replay_matches(&stale);

    // 10. Unset max_days_since_last_checkin -> SettingNotSet + blocking_settings.
    let mut unset = passing.clone();
    unset.disk_encryption_settings =
        Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters).into_vec();
    let unset_res = &rules::evaluate_all(WORKSPACE, &unset)[4];
    assert_eq!(unset_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_res.blocking_settings(),
        &[MAX_DAYS_SINCE_LAST_CHECKIN.key]
    );
    assert_offline_replay_matches(&unset);

    // 11. HTTP 402 on System Insights -> OutOfLicence, NEVER missing systeminsights.readonly.
    let mut si_402 = passing.clone();
    si_402.disk_encryption_volumes.clear();
    si_402.disk_encryption_error = Some(SourceError::PaymentRequired);
    si_402.bitlocker_volumes.clear();
    si_402.bitlocker_error = Some(SourceError::PaymentRequired);
    let si_402_res = &rules::evaluate_all(WORKSPACE, &si_402)[4];
    assert_eq!(si_402_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        si_402_res.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    let si_grants = rules::scope_grants(&si_402);
    assert_eq!(
        si_grants
            .iter()
            .find(|(s, _)| *s == SYSTEM_INSIGHTS_SCOPE)
            .unwrap()
            .1,
        None,
        "HTTP 402 must NEVER mark systeminsights.readonly as missing"
    );
    let si_402_doc = record_json(si_402_res);
    assert!(
        si_402_doc.contains("System Insights"),
        "System Insights HTTP 402 observation must identify System Insights: {si_402_doc}"
    );
    assert_offline_replay_matches(&si_402);

    // 12. HTTP 403 on /api/systems -> MissingPermission naming systems.readonly.
    let mut sys_403 = passing.clone();
    sys_403.systems.clear();
    sys_403.systems_error = Some(SourceError::ScopeDenied);
    let sys_403_res = &rules::evaluate_all(WORKSPACE, &sys_403)[4];
    assert_eq!(sys_403_res.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        sys_403_res.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(record_json(sys_403_res).contains(SYSTEMS_SCOPE));
    assert_offline_replay_matches(&sys_403);

    // 13. Partial error on unrelated OS endpoint (macOS-only fleet + bitlocker_error) ->
    //     InsufficientEvidence AND matches offline replay via source_incomplete.
    let mut mac_only_bl_err = passing_provider_inputs();
    mac_only_bl_err.systems = vec![passing_provider_inputs().systems[0].clone()];
    mac_only_bl_err.disk_encryption_volumes =
        vec![passing_provider_inputs().disk_encryption_volumes[0].clone()];
    mac_only_bl_err.bitlocker_volumes.clear();
    mac_only_bl_err.bitlocker_error = Some(SourceError::Unavailable);
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &mac_only_bl_err)[4].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&mac_only_bl_err);

    // 14. Unknown OS -> PlatformUnknown; empty in-scope fleet -> InsufficientEvidence (never Passed).
    let mut unknown_os = passing.clone();
    unknown_os.systems.push(managed_system(
        "sys-bsd",
        Some("FreeBSD"),
        Some("SNBSD1"),
        Some(true),
        Some(recent),
        None,
    ));
    let uo_detail = rules::assess_disk_encryption(&unknown_os);
    assert_eq!(uo_detail.outcome, Outcome::InsufficientEvidence);
    assert!(
        uo_detail
            .devices
            .iter()
            .any(|d| d.system_id == "sys-bsd"
                && d.standing == DiskEncryptionStanding::PlatformUnknown)
    );
    assert_offline_replay_matches(&unknown_os);

    let mut empty_fleet = passing;
    empty_fleet.systems.clear();
    empty_fleet.disk_encryption_volumes.clear();
    empty_fleet.bitlocker_volumes.clear();
    assert_eq!(
        rules::evaluate_all(WORKSPACE, &empty_fleet)[4].outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_offline_replay_matches(&empty_fleet);
}

#[test]
fn disk_encryption_offline_replay_catches_setting_tampering_and_trims_under_64kib() {
    let observed_at = fixed_time("2026-12-07T10:00:00Z");
    let mut inputs = passing_provider_inputs();
    // Oldest encrypted device checked in 3 days ago; window is 7 days -> Passed.
    inputs.systems[0].last_contact = Some(observed_at - chrono::Duration::days(3));
    let pass_res = &rules::evaluate_all(WORKSPACE, &inputs)[4];
    assert_eq!(pass_res.outcome(), ContractOutcome::Passed);

    // Sanity check: unmodified readdressed bundle verifies.
    assert!(
        readdressed_bundle(pass_res, |_| {})
            .replay_judged(RULES, &JUDGES)
            .is_ok()
    );

    // Tampering max_days_since_last_checkin from 7 down to 1 (recomputing check_id) makes the
    // 3-day-old device stale -> judge computes InsufficientEvidence != Passed -> REJECTED!
    let tampered_window = readdressed_bundle(pass_res, |record| {
        for setting in record["settings"].as_array_mut().unwrap() {
            if setting["key"] == MAX_DAYS_SINCE_LAST_CHECKIN.key {
                setting["value"] = json!({ "kind": "days", "days": 1 });
            }
        }
    });
    assert!(tampered_window.replay_judged(RULES, &JUDGES).is_err());

    // Tampering excluded_system_ids (recomputing check_id) fails consistent() -> REJECTED!
    let tampered_excluded = readdressed_bundle(pass_res, |record| {
        for setting in record["settings"].as_array_mut().unwrap() {
            if setting["key"] == EXCLUDED_SYSTEM_IDS.key {
                setting["state"] = json!("operator");
                setting["value"] = json!({ "kind": "names", "names": ["sys-extra"] });
            }
        }
    });
    assert!(tampered_excluded.replay_judged(RULES, &JUDGES).is_err());

    // Tampering judged timestamp invariant (encrypted > 0 with null oldestEncryptedCheckinAt) -> REJECTED!
    let tampered_timestamp = readdressed_bundle(pass_res, |record| {
        record["judged"]["oldestEncryptedCheckinAt"] = json!(null);
    });
    assert!(tampered_timestamp.replay_judged(RULES, &JUDGES).is_err());

    // Truncated judged payload omitting required sourceIncomplete field -> REJECTED!
    let missing_source_incomplete = readdressed_bundle(pass_res, |record| {
        record["judged"]
            .as_object_mut()
            .unwrap()
            .remove("sourceIncomplete");
    });
    assert!(
        missing_source_incomplete
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Large fleet (600 managed computers) trims cleanly under portable::MAX_BYTES (64 KiB)
    // and verifies offline via portable::verify_judged.
    let mut large = passing_provider_inputs();
    large.systems.clear();
    large.disk_encryption_volumes.clear();
    large.bitlocker_volumes.clear();
    let recent = observed_at - chrono::Duration::hours(2);
    for i in 0..600 {
        let id = format!("sys-fleet-{i:04}");
        large.systems.push(managed_system(
            &id,
            Some("Mac OS X"),
            Some(&format!("C02FLEET{i:04}")),
            Some(true),
            Some(recent),
            Some(SystemFde {
                active: Some(i != 0),
                key_present: Some(true),
            }),
        ));
        large.disk_encryption_volumes.push(de_volume(
            &id,
            "/dev/disk3s5",
            &format!("uuid-{i:04}"),
            Some(if i == 0 { 0 } else { 1 }),
            Some(if i == 0 { "not encrypted" } else { "encrypted" }),
        ));
    }
    let large_res = &rules::evaluate_all(WORKSPACE, &large)[4];
    assert_eq!(large_res.outcome(), ContractOutcome::Failed);
    assert!(
        portable::fits(WORKSPACE, large_res),
        "600-device JumpCloud disk encryption record must fit within portable::MAX_BYTES"
    );
    assert!(
        large_res
            .observations()
            .iter()
            .any(|fact| fact.key == "devices-not-listed"),
        "trimmed export must include a devices-not-listed summary observation"
    );
    let bundle = portable::export(WORKSPACE, large_res).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = format!("sha256:{}", sha256_hex(&bytes));
    let verified = portable::verify_judged(bytes.as_slice(), &digest, RULES, &JUDGES)
        .expect("trimmed 600-device bundle must verify offline");
    assert_eq!(verified.outcome, ContractOutcome::Failed);
    assert_offline_replay_matches(&large);
}

#[test]
fn legacy_four_rule_jumpcloud_receipt_deserializes_and_replays_identically() {
    // Build a real receipt, then strip every post-MDM field to simulate a historical pre-MDM
    // jumpcloud-receipt@1 row persisted in jumpcloud_runs.receipt JSONB.
    let inputs = passing_provider_inputs();
    let current = Receipt::new(WORKSPACE, inputs);
    let mut raw = serde_json::to_value(&current).unwrap();
    let raw_inputs = raw["inputs"].as_object_mut().unwrap();
    for key in [
        "systems",
        "systemsError",
        "diskEncryptionVolumes",
        "diskEncryptionError",
        "bitlockerVolumes",
        "bitlockerError",
        "diskEncryptionSettings",
    ] {
        raw_inputs.remove(key);
    }
    let raw_assessment = raw["assessment"].as_object_mut().unwrap();
    raw_assessment.remove("diskEncryption");
    raw_assessment.remove("diskEncryptionDetail");

    let mut legacy: Receipt =
        serde_json::from_value(raw).expect("legacy 4-rule jumpcloud-receipt@1 must deserialize");
    assert!(legacy.inputs.systems.is_empty());
    assert!(legacy.assessment.disk_encryption.is_none());
    assert!(legacy.assessment.disk_encryption_detail.is_none());
    assert_eq!(
        legacy.replay(WORKSPACE).as_ref(),
        Some(&legacy.assessment),
        "legacy 4-rule receipt must replay offline identically"
    );

    // Scopes for a historical 4-rule receipt leave systems.readonly & systeminsights.readonly None.
    let grants = rules::receipt_scope_grants(&legacy);
    assert_eq!(
        grants.iter().find(|(s, _)| *s == SYSTEMS_SCOPE).unwrap().1,
        None
    );
    assert_eq!(
        grants
            .iter()
            .find(|(s, _)| *s == SYSTEM_INSIGHTS_SCOPE)
            .unwrap()
            .1,
        None
    );
    assert_eq!(
        grants.iter().find(|(s, _)| *s == USERS_SCOPE).unwrap().1,
        Some(true)
    );

    // Unknown disk_encryption rule_version fails closed with None on Receipt::replay().
    let mut bad_de = current;
    bad_de
        .assessment
        .disk_encryption
        .as_mut()
        .unwrap()
        .rule_version = "jumpcloud.disk-encryption@999".to_owned();
    assert!(bad_de.replay(WORKSPACE).is_none());

    // Inconsistent legacy receipt (disk_encryption: None with disk_encryption_detail: Some) -> None.
    legacy.assessment.disk_encryption_detail = bad_de.assessment.disk_encryption_detail;
    assert!(legacy.replay(WORKSPACE).is_none());
}

#[test]
fn device_roster_includes_sleeping_laptops_and_is_incomplete_on_systems_error() {
    let mut inputs = passing_provider_inputs();
    inputs.systems[0].active = Some(false);
    inputs.systems[1].serial_number = Some("   ".to_owned());

    let complete = rules::device_roster(&inputs);
    assert!(complete.complete);
    assert_eq!(complete.devices.len(), 3);
    let mac = complete
        .devices
        .iter()
        .find(|d| d.id == SYS_MAC_ID)
        .expect("sleeping active:false Mac must remain in device_rosters");
    assert_eq!(mac.platform, Platform::Macos);
    assert_eq!(mac.serial_number.as_deref(), Some(SYS_MAC_SERIAL));
    let win = complete
        .devices
        .iter()
        .find(|d| d.id == SYS_WIN_ID)
        .unwrap();
    assert_eq!(win.platform, Platform::Windows);
    assert_eq!(win.serial_number, None);

    inputs.systems_error = Some(SourceError::ScopeDenied);
    let incomplete = rules::device_roster(&inputs);
    assert!(!incomplete.complete);
    assert!(incomplete.devices.is_empty());
}

#[test]
fn linux_never_fails_key_not_escrowed_on_fde_key_present_false() {
    let recent = fixed_time("2026-12-07T09:00:00Z");

    // Compliant Linux computer with LUKS encrypted in System Insights and JumpCloud's zero-value
    // fde.keyPresent = false (JumpCloud does not escrow Linux recovery keys) -> Encrypted / Passed.
    let mut passing = passing_provider_inputs();
    passing.systems = vec![managed_system(
        SYS_LINUX_ID,
        Some("Ubuntu"),
        Some(SYS_LINUX_SERIAL),
        Some(true),
        Some(recent),
        Some(SystemFde {
            active: Some(true),
            key_present: Some(false),
        }),
    )];
    passing.disk_encryption_volumes = vec![de_volume(
        SYS_LINUX_ID,
        "/dev/mapper/ubuntu--vg-root",
        "uuid-linux-root-003",
        Some(1),
        Some("encrypted"),
    )];
    passing.bitlocker_volumes.clear();

    let detail = rules::assess_disk_encryption(&passing);
    assert_eq!(detail.outcome, Outcome::Passed);
    assert_eq!(detail.encrypted, 1);
    assert_eq!(detail.key_not_escrowed, 0);
    assert_eq!(
        detail.devices[0].standing,
        DiskEncryptionStanding::Encrypted
    );
    assert_offline_replay_matches(&passing);

    // Linux with fde.active = false still fails as NotEncrypted.
    let mut unencrypted = passing;
    unencrypted.systems[0].fde = Some(SystemFde {
        active: Some(false),
        key_present: Some(false),
    });
    let fail_detail = rules::assess_disk_encryption(&unencrypted);
    assert_eq!(fail_detail.outcome, Outcome::Failed);
    assert_eq!(fail_detail.not_encrypted, 1);
    assert_eq!(fail_detail.key_not_escrowed, 0);
    assert_eq!(
        fail_detail.devices[0].standing,
        DiskEncryptionStanding::NotEncrypted
    );
    assert_offline_replay_matches(&unencrypted);
}

#[test]
fn systems_fde_decides_macos_and_windows_without_system_insights() {
    let recent = fixed_time("2026-12-07T09:00:00Z");
    let mac = managed_system(
        SYS_MAC_ID,
        Some("Mac OS X"),
        Some(SYS_MAC_SERIAL),
        Some(true),
        Some(recent),
        Some(SystemFde {
            active: Some(true),
            key_present: Some(true),
        }),
    );
    let win = managed_system(
        SYS_WIN_ID,
        Some("Windows"),
        Some(SYS_WIN_SERIAL),
        Some(true),
        Some(recent),
        Some(SystemFde {
            active: Some(true),
            key_present: Some(true),
        }),
    );

    // 1. macOS + Windows with fde.active = true and HTTP 402 on System Insights -> Passed,
    //    Complete coverage, Verified health, run_complete == true, scope stays None, replay matches.
    let mut mac_win_402 = passing_provider_inputs();
    mac_win_402.systems = vec![mac.clone(), win.clone()];
    mac_win_402.disk_encryption_volumes.clear();
    mac_win_402.bitlocker_volumes.clear();
    mac_win_402.disk_encryption_error = Some(SourceError::PaymentRequired);
    mac_win_402.bitlocker_error = Some(SourceError::PaymentRequired);

    let detail = rules::assess_disk_encryption(&mac_win_402);
    assert_eq!(detail.outcome, Outcome::Passed);
    assert_eq!(detail.coverage, CoverageState::Complete);
    assert!(detail.coverage_reasons.is_empty());
    assert_eq!(detail.encrypted, 2);
    assert_eq!(detail.undecided, 0);
    assert_eq!(
        schedule::run_health(&mac_win_402, None),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    assert!(schedule::run_complete(&mac_win_402, None));
    assert_eq!(
        rules::scope_grants(&mac_win_402)
            .iter()
            .find(|(s, _)| *s == SYSTEM_INSIGHTS_SCOPE)
            .unwrap()
            .1,
        None,
        "HTTP 402 must still keep systeminsights.readonly granted = None"
    );
    assert_offline_replay_matches(&mac_win_402);

    // 2. macOS + Windows with HTTP 200 OK and empty System Insights rows -> Passed.
    let mut mac_win_200_empty = mac_win_402.clone();
    mac_win_200_empty.disk_encryption_error = None;
    mac_win_200_empty.bitlocker_error = None;
    let empty_detail = rules::assess_disk_encryption(&mac_win_200_empty);
    assert_eq!(empty_detail.outcome, Outcome::Passed);
    assert_eq!(empty_detail.coverage, CoverageState::Complete);
    assert_eq!(empty_detail.encrypted, 2);
    assert_offline_replay_matches(&mac_win_200_empty);

    // 3. macOS or Windows with fde.active = None on HTTP 402 -> InsufficientEvidence (OutOfLicence),
    //    Degraded health, run_complete == false.
    for idx in [0usize, 1usize] {
        let mut missing_fde = mac_win_402.clone();
        missing_fde.systems[idx].fde = Some(SystemFde {
            active: None,
            key_present: Some(true),
        });
        let missing_detail = rules::assess_disk_encryption(&missing_fde);
        assert_eq!(missing_detail.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            missing_detail.coverage_reasons,
            vec![CoverageReason::OutOfLicence]
        );
        assert_eq!(
            schedule::run_health(&missing_fde, None),
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::OutOfLicence),
            }
        );
        assert!(!schedule::run_complete(&missing_fde, None));
        assert_offline_replay_matches(&missing_fde);
    }

    // 4. Linux computer on HTTP 402 (even with fde.active = true) -> InsufficientEvidence
    //    (OutOfLicence), Degraded health, run_complete == false, while macOS/Windows stay Encrypted.
    let mut with_linux_402 = mac_win_402.clone();
    with_linux_402.systems.push(managed_system(
        SYS_LINUX_ID,
        Some("Ubuntu"),
        Some(SYS_LINUX_SERIAL),
        Some(true),
        Some(recent),
        Some(SystemFde {
            active: Some(true),
            key_present: Some(false),
        }),
    ));
    let linux_detail = rules::assess_disk_encryption(&with_linux_402);
    assert_eq!(linux_detail.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        linux_detail.coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    assert_eq!(
        schedule::run_health(&with_linux_402, None),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::OutOfLicence),
        }
    );
    assert!(!schedule::run_complete(&with_linux_402, None));
    let standing_of = |id: &str| {
        linux_detail
            .devices
            .iter()
            .find(|d| d.system_id == id)
            .unwrap()
            .standing
    };
    assert_eq!(standing_of(SYS_MAC_ID), DiskEncryptionStanding::Encrypted);
    assert_eq!(standing_of(SYS_WIN_ID), DiskEncryptionStanding::Encrypted);
    assert_eq!(
        standing_of(SYS_LINUX_ID),
        DiskEncryptionStanding::UndecidedState
    );
    assert_offline_replay_matches(&with_linux_402);

    // 5. macOS with fde.active = false or keyPresent = false on HTTP 402 -> Failed.
    let mut mac_not_encrypted = mac_win_402.clone();
    mac_not_encrypted.systems[0].fde = Some(SystemFde {
        active: Some(false),
        key_present: Some(true),
    });
    let fail_not_enc = rules::assess_disk_encryption(&mac_not_encrypted);
    assert_eq!(fail_not_enc.outcome, Outcome::Failed);
    assert_eq!(fail_not_enc.not_encrypted, 1);
    assert_offline_replay_matches(&mac_not_encrypted);

    let mut mac_no_escrow = mac_win_402;
    mac_no_escrow.systems[0].fde = Some(SystemFde {
        active: Some(true),
        key_present: Some(false),
    });
    let fail_no_escrow = rules::assess_disk_encryption(&mac_no_escrow);
    assert_eq!(fail_no_escrow.outcome, Outcome::Failed);
    assert_eq!(fail_no_escrow.key_not_escrowed, 1);
    assert_offline_replay_matches(&mac_no_escrow);
}

#[test]
fn jumpcloud_leavers_multiple_hr_sources_fail_closed_and_preserve_legacy_receipt_replay() {
    // 1. Legacy receipt JSON without `hrRosterConflicts` deserializes and replays identically.
    let legacy_inputs = passing_provider_inputs();
    let legacy_receipt = Receipt::new(WORKSPACE, legacy_inputs);
    let legacy_json = serde_json::to_value(&legacy_receipt).unwrap();
    assert!(legacy_json["inputs"].get("hrRosterConflicts").is_none());
    let restored: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(
        restored.replay(WORKSPACE).as_ref(),
        Some(&legacy_receipt.assessment)
    );

    // 2. Multiple active HR sources fail closed with InsufficientEvidence and replay offline via
    //    both Receipt::replay() and portable::Bundle::replay_judged().
    let mut conflict_inputs = passing_provider_inputs();
    conflict_inputs.hr_roster = None;
    conflict_inputs.hr_roster_conflicts = vec![Provider::Bamboohr, Provider::Deel];
    let results = rules::evaluate_all(WORKSPACE, &conflict_inputs);
    let leavers = results
        .iter()
        .find(|result| result.collection().rule.id == LEAVERS_SUSPENDED.id)
        .unwrap();
    assert_eq!(leavers.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(
        leavers.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert!(
        leavers.observations().iter().any(
            |obs| obs.detail.contains("BambooHR and Deel") && obs.detail.contains("Disconnect")
        )
    );
    assert_offline_replay_matches(&conflict_inputs);
}

#[test]
fn jumpcloud_leavers_multi_hr_composed_roster_attributes_sources_overrides_active_and_reports_conflicts()
 {
    let as_of_bhr = fixed_time("2026-12-07T09:00:00Z");
    let as_of_deel = fixed_time("2026-12-07T08:00:00Z");
    let leavers_check = |inputs: &Inputs| -> CheckResult {
        rules::evaluate_all(WORKSPACE, inputs)
            .into_iter()
            .find(|result| result.collection().rule.id == LEAVERS_SUSPENDED.id)
            .unwrap()
    };

    // 1. Two active HR sources (BambooHR + Deel): disjoint leavers + active-overrides-leaver
    //    (marcus active in BambooHR, leaver in Deel -> NOT flagged) -> Passed with per-person
    //    source provenance and offline replay parity.
    let composed_clean = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: as_of_bhr,
                complete: true,
                people: vec![
                    person(
                        "b-former",
                        Status::Leaver,
                        Some("former@northwind.example"),
                        Some(day(2026, 12, 1)),
                    ),
                    person(
                        "b-marcus",
                        Status::Active,
                        Some("marcus@northwind.example"),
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
                as_of: as_of_deel,
                complete: true,
                people: vec![
                    person(
                        "d-removed",
                        Status::Leaver,
                        Some("removed@northwind.example"),
                        Some(day(2026, 11, 20)),
                    ),
                    person(
                        "d-marcus",
                        Status::Leaver,
                        Some("marcus@northwind.example"),
                        Some(day(2026, 11, 1)),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut clean_inputs = passing_provider_inputs();
    clean_inputs.hr_roster = Some(RecordedRoster::from(
        composed_clean.single().unwrap().clone(),
    ));
    let passed = leavers_check(&clean_inputs);
    assert_eq!(passed.outcome(), ContractOutcome::Passed);
    let roster_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key == "roster")
        .unwrap();
    assert!(
        roster_obs.detail.contains("BambooHR and Deel"),
        "{roster_obs:?}"
    );
    let bhr_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key.ends_with("-bamboohr:b-former"))
        .unwrap();
    assert!(
        bhr_obs.source.contains("BambooHR") && !bhr_obs.source.contains("Deel"),
        "{bhr_obs:?}"
    );
    let deel_obs = passed
        .observations()
        .iter()
        .find(|obs| obs.key.ends_with("-deel:d-removed"))
        .unwrap();
    assert!(
        deel_obs.source.contains("Deel") && !deel_obs.source.contains("BambooHR"),
        "{deel_obs:?}"
    );
    assert!(
        !passed
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("marcus@northwind.example")),
        "active-overrides-leaver person must not be flagged as a leaver"
    );
    assert_offline_replay_matches(&clean_inputs);

    // 2. Incomplete second HR source fails closed naming the incomplete HR source.
    let incomplete_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: as_of_bhr,
                complete: true,
                people: vec![person(
                    "b-former",
                    Status::Leaver,
                    Some("former@northwind.example"),
                    Some(day(2026, 12, 1)),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: as_of_deel,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut inc_inputs = passing_provider_inputs();
    inc_inputs.hr_roster = Some(RecordedRoster::from(
        incomplete_multi.single().unwrap().clone(),
    ));
    let incomplete = leavers_check(&inc_inputs);
    assert_eq!(incomplete.outcome(), ContractOutcome::InsufficientEvidence);
    let gap_obs = incomplete
        .observations()
        .iter()
        .find(|obs| obs.key == "evidence-gap-roster")
        .unwrap();
    assert!(
        gap_obs.detail.contains("BambooHR and Deel") && gap_obs.detail.contains("Deel"),
        "{gap_obs:?}"
    );
    assert_offline_replay_matches(&inc_inputs);

    // 3. Conflicting person between sources alongside clean leavers prevents false Pass ->
    //    InsufficientEvidence with `hr-roster-conflict-0` and offline replay parity.
    let conflict_with_pass = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: as_of_bhr,
                complete: true,
                people: vec![
                    person(
                        "b-former",
                        Status::Leaver,
                        Some("former@northwind.example"),
                        Some(day(2026, 12, 1)),
                    ),
                    person(
                        "b-conf",
                        Status::Active,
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
                as_of: as_of_deel,
                complete: true,
                people: vec![person(
                    "d-conf",
                    Status::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut conf_inputs = passing_provider_inputs();
    conf_inputs.hr_roster = Some(RecordedRoster::from(
        conflict_with_pass.single().unwrap().clone(),
    ));
    let conflicted = leavers_check(&conf_inputs);
    assert_eq!(conflicted.outcome(), ContractOutcome::InsufficientEvidence);
    let conflict_obs = conflicted
        .observations()
        .iter()
        .find(|obs| obs.key == "hr-roster-conflict-0")
        .expect("missing hr-roster-conflict-0");
    assert_eq!(conflict_obs.label, "Conflicting HR record");
    assert!(
        conflict_obs.detail.contains("conflict@northwind.example"),
        "{conflict_obs:?}"
    );
    assert_offline_replay_matches(&conf_inputs);

    // 4. Conflicting person alongside an active leaver past grace preserves Failed and replays.
    let conflict_with_fail = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: as_of_bhr,
                complete: true,
                people: vec![
                    person(
                        "b-marcus-left",
                        Status::Leaver,
                        Some("marcus@northwind.example"),
                        Some(day(2026, 11, 1)),
                    ),
                    person(
                        "b-conf",
                        Status::Active,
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
                as_of: as_of_deel,
                complete: true,
                people: vec![person(
                    "d-conf",
                    Status::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut fail_inputs = passing_provider_inputs();
    fail_inputs.hr_roster = Some(RecordedRoster::from(
        conflict_with_fail.single().unwrap().clone(),
    ));
    let failed = leavers_check(&fail_inputs);
    assert_eq!(failed.outcome(), ContractOutcome::Failed);
    assert!(
        failed
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
    assert_offline_replay_matches(&fail_inputs);

    // 5. All-conflicting composed roster (`people.is_empty() && !conflicts.is_empty()`) reports
    //    HR conflicts with InsufficientEvidence rather than NotApplicable / empty roster.
    let all_conflicting = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: as_of_bhr,
                complete: true,
                people: vec![person(
                    "b-conf",
                    Status::Active,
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
                as_of: as_of_deel,
                complete: true,
                people: vec![person(
                    "d-conf",
                    Status::NotStarted,
                    Some("conflict@northwind.example"),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut all_conf_inputs = passing_provider_inputs();
    all_conf_inputs.hr_roster = Some(RecordedRoster::from(
        all_conflicting.single().unwrap().clone(),
    ));
    let all_conf = leavers_check(&all_conf_inputs);
    assert_eq!(all_conf.outcome(), ContractOutcome::InsufficientEvidence);
    assert!(
        !all_conf
            .observations()
            .iter()
            .any(|obs| obs.key == "summary-nobody-left")
    );
    assert!(
        all_conf
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
    assert_offline_replay_matches(&all_conf_inputs);
}
