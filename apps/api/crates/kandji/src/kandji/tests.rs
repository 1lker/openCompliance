use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::IntoResponse,
};
use chrono::{TimeZone, Utc};
use open_compliance_connectors::{
    connector_contract::{
        CoverageReason, Outcome as ContractOutcome, health::HealthState, portable,
    },
    device_roster::Platform,
    secret_file::MAX_CREDENTIAL_FILE_BYTES,
    test_settings::{Settings, Value as SettingValue},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use super::{
    Config, Failure, api_origin,
    client::{
        ApiToken, DEVICE_INFORMATION_PATH, FILEVAULT_PATH, Kandji, MAX_PAGE_LIMIT, ratelimit_reset,
    },
    deadline, observe,
    rules::{
        DEVICE_INFO_PERMISSION, DeviceInfo, EXCLUDED_BLUEPRINT_IDS, FILEVAULT_PARAMETERS,
        FILEVAULT_PERMISSION, FILEVAULT_RULE, FileVaultParameters, FileVaultRecord,
        FileVaultStanding, Inputs, JUDGES, KandjiFamily, MAX_DAYS_SINCE_LAST_CHECKIN, Outcome,
        RULES, Receipt, SourceError, assess_filevault, classify_kandji_family, device_roster,
        filevault_result,
    },
    test_support::{
        API_TOKEN, APPLE_TV, FakeKandji, MAC_ENCRYPTED, MAC_EXCLUDED_BLUEPRINT,
        MAC_KEY_NOT_ESCROWED, MAC_MISSING_FROM_ROSTER, MAC_MISSING_REPORT, MAC_MISSING_SERIAL,
        MAC_STALE, MAC_UNENCRYPTED, MAC_UNMANAGED, Page, RECOVERY_KEY_SENTINEL,
        STANDARD_BLUEPRINT_ID, WIN_LAPTOP, device_json, filevault_parameters,
        filevault_settings_from, filevault_test_settings, prism_page, token_file, token_file_with,
    },
};
use crate::access::AccessPolicy;

fn policy(public_demo: bool) -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", public_demo, public_demo).unwrap()
}

fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    }
}

fn readdressed_bundle(workspace: &str, document: Value) -> portable::Bundle {
    let mut canonical = document.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    let hex = digest.strip_prefix("sha256:").unwrap();
    portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: workspace.to_owned(),
        check_id: format!("{}-{hex}", FILEVAULT_RULE.check_prefix),
        record: document,
    }
}

#[derive(Clone, Default)]
struct CaptureBuffer(Arc<Mutex<Vec<u8>>>);

struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureBuffer {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriter(self.0.clone())
    }
}

impl CaptureBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[test]
fn api_origin_validates_only_official_kandji_and_iru_origins() {
    for (valid, expected_host) in [
        ("https://northwind.api.kandji.io", "northwind.api.kandji.io"),
        (
            "https://Northwind.api.kandji.io/",
            "northwind.api.kandji.io",
        ),
        (
            "https://northwind.api.eu.kandji.io",
            "northwind.api.eu.kandji.io",
        ),
        ("https://acme-prod-1.api.iru.com", "acme-prod-1.api.iru.com"),
        ("https://a.api.eu.iru.com/", "a.api.eu.iru.com"),
    ] {
        let parsed = api_origin(valid).unwrap_or_else(|| panic!("expected valid: {valid}"));
        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some(expected_host));
    }

    let long_label = format!("https://{}.api.kandji.io", "a".repeat(64));
    for invalid in [
        "",
        "http://northwind.api.kandji.io",
        "https://127.0.0.1",
        "https://[::1]",
        "https://api.kandji.io",
        "https://api.eu.kandji.io",
        "https://api.iru.com",
        "https://api.eu.iru.com",
        "https://a.b.api.kandji.io",
        "https://-bad.api.kandji.io",
        "https://bad-.api.kandji.io",
        "https://bad_sub.api.kandji.io",
        "https://northwind.api.kandji.io.",
        "https://northwind.api.kandji.io:443",
        "https://northwind.api.kandji.io:8443",
        "https://user:pass@northwind.api.kandji.io",
        "https://northwind.api.kandji.io/api/v1",
        "https://northwind.api.kandji.io?x=1",
        "https://northwind.api.kandji.io#frag",
        "https://northwind.api.kandji.io\\",
        "https://north\twind.api.kandji.io",
        "https://north\rwind.api.kandji.io",
        "https://north\nwind.api.kandji.io",
        "https://nörthwind.api.kandji.io",
        "https://northwind.api.kandji.io.evil.example",
        "https://example.com",
        &long_label,
    ] {
        assert!(api_origin(invalid).is_none(), "must reject: {invalid}");
    }
}

#[test]
fn config_enforces_oidc_no_demo_and_all_settings() {
    let (_dir, file) = token_file();
    let path = file.display().to_string();
    let valid = [
        ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KANDJI_URL",
            "https://northwind.api.iru.com",
        ),
        ("OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE", &path),
    ];

    assert!(
        Config::from_settings(&policy(false), true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    assert!(Config::from_settings(&policy(true), true, lookup(&valid)).is_err());
    assert!(Config::from_settings(&policy(false), false, lookup(&valid)).is_err());

    let demo_ws = [
        ("OPEN_COMPLIANCE_KANDJI_WORKSPACE", "demo"),
        (
            "OPEN_COMPLIANCE_KANDJI_URL",
            "https://northwind.api.iru.com",
        ),
        ("OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE", &path),
    ];
    assert!(Config::from_settings(&policy(false), true, lookup(&demo_ws)).is_err());

    let cfg = Config::from_settings(&policy(false), true, lookup(&valid))
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), "northwind");
    assert_eq!(cfg.api_host(), "northwind.api.iru.com");
    assert!(!format!("{cfg:?}").contains(API_TOKEN));
}

#[test]
fn classify_kandji_family_distinguishes_mac_non_mac_appliances_and_unknown() {
    assert_eq!(classify_kandji_family(Some("Mac")), KandjiFamily::Mac);
    assert_eq!(
        classify_kandji_family(Some("macOS 15.1")),
        KandjiFamily::Mac
    );
    assert_eq!(
        classify_kandji_family(Some("Windows")),
        KandjiFamily::NonMacRecognized(Platform::Windows)
    );
    assert_eq!(
        classify_kandji_family(Some("Ubuntu 24.04")),
        KandjiFamily::NonMacRecognized(Platform::Linux)
    );
    assert_eq!(
        classify_kandji_family(Some("iPhone")),
        KandjiFamily::NonMacRecognized(Platform::Ios)
    );
    assert_eq!(
        classify_kandji_family(Some("iPad")),
        KandjiFamily::NonMacRecognized(Platform::Ipados)
    );
    assert_eq!(
        classify_kandji_family(Some("Android")),
        KandjiFamily::NonMacRecognized(Platform::Android)
    );
    assert_eq!(
        classify_kandji_family(Some("ChromeOS")),
        KandjiFamily::NonMacRecognized(Platform::Chromeos)
    );
    for appliance in [
        "AppleTV", "Apple TV", "tvOS", "tvOS 18", "visionOS", "watchOS",
    ] {
        assert_eq!(
            classify_kandji_family(Some(appliance)),
            KandjiFamily::AppleAppliance,
            "{appliance}"
        );
    }
    assert_eq!(classify_kandji_family(None), KandjiFamily::Unknown);
    assert_eq!(classify_kandji_family(Some("   ")), KandjiFamily::Unknown);
    assert_eq!(
        classify_kandji_family(Some("FreeBSD")),
        KandjiFamily::Unknown
    );
    // Preserve device_roster::Platform::parse("tvOS") == Platform::Other unchanged.
    assert_eq!(Platform::parse("tvOS"), Platform::Other);
}

#[test]
fn ratelimit_reset_handles_epoch_and_delta_seconds() {
    let now_unix = 1_800_000_000i64;
    let now_unix_u64 = u64::try_from(now_unix).unwrap();
    assert_eq!(
        ratelimit_reset("1800000045", now_unix),
        Some(Duration::from_secs(45))
    );
    // Past/current-second Unix epochs (clock skew) return 0s so fetch_page falls back to backoff.
    assert_eq!(
        ratelimit_reset(&(now_unix - 1).to_string(), now_unix),
        Some(Duration::ZERO)
    );
    assert_eq!(
        ratelimit_reset(&now_unix.to_string(), now_unix),
        Some(Duration::ZERO)
    );
    // u64::MAX parses without i64 overflow and clamps against now_unix.
    assert_eq!(
        ratelimit_reset(&u64::MAX.to_string(), now_unix),
        Some(Duration::from_secs(u64::MAX - now_unix_u64))
    );
    assert_eq!(ratelimit_reset("999999999999999999999999", now_unix), None);
    assert_eq!(
        ratelimit_reset("30", now_unix),
        Some(Duration::from_secs(30))
    );
    assert_eq!(ratelimit_reset("0", now_unix), Some(Duration::ZERO));
    assert_eq!(ratelimit_reset("-5", now_unix), None);
    assert_eq!(ratelimit_reset("not-a-number", now_unix), None);
}

#[tokio::test]
async fn secret_file_refusals_make_zero_http_calls() {
    let fake = FakeKandji::start().await;
    let dir = tempfile::tempdir().unwrap();

    // 1. Missing file
    let missing = dir.path().join("missing-token");
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), missing);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );

    // 2. Symlink
    let real = dir.path().join("real-token");
    std::fs::write(&real, format!("{API_TOKEN}\n")).unwrap();
    let link = dir.path().join("symlink-token");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), link);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));

    // 3. Directory
    let sub = dir.path().join("dir-token");
    std::fs::create_dir(&sub).unwrap();
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), sub);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));

    // 4. Oversized (> 64 KiB)
    let oversized = dir.path().join("oversized-token");
    let limit = usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap();
    std::fs::write(&oversized, "a".repeat(limit + 1)).unwrap();
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), oversized);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));

    // 5. Token containing internal whitespace
    let (_d, bad_tok) = token_file_with("token with spaces");
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), bad_tok);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));

    assert!(
        fake.requests().is_empty(),
        "unreadable token file must never contact Kandji API"
    );
}

#[tokio::test]
async fn acceptance_passing_failing_missing_roster_unreadable_and_secret_hygiene() {
    let fake = FakeKandji::start().await;
    fake.all_passing();
    let (_dir, path) = token_file();
    let cfg = Config::with_origin_for_test("northwind", fake.origin.clone(), path);
    let settings = filevault_test_settings();

    // Capture tracing logs to assert zero secret leakage.
    let logs = CaptureBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Passing fleet (Windows, Apple TV, excluded blueprint, unmanaged ignored cleanly).
    let passed = observe(&cfg, &settings, deadline()).await;
    assert_eq!(passed.failure, None);
    assert_eq!(passed.health.state, HealthState::Verified);
    assert_eq!(passed.receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(passed.receipt.filevault.in_scope, 1);
    assert_eq!(passed.receipt.filevault.encrypted, 1);
    assert_eq!(passed.receipt.replay(), Some(Outcome::Passed));

    // Verify shared device_roster includes Mac + Windows, excludes unmanaged and Apple TV.
    let roster = device_roster(&passed.receipt.inputs);
    assert!(roster.complete);
    let roster_ids: Vec<&str> = roster.devices.iter().map(|d| d.id.as_str()).collect();
    assert!(roster_ids.contains(&MAC_ENCRYPTED));
    assert!(roster_ids.contains(&MAC_EXCLUDED_BLUEPRINT));
    assert!(roster_ids.contains(&WIN_LAPTOP));
    assert!(!roster_ids.contains(&MAC_UNMANAGED));
    assert!(
        !roster_ids.contains(&APPLE_TV),
        "Apple TV must not pollute device_rosters as Platform::Other"
    );
    let win = roster.devices.iter().find(|d| d.id == WIN_LAPTOP).unwrap();
    assert_eq!(win.platform, Platform::Windows);

    // Export portable bundle and verify offline replay.
    let check = filevault_result(
        "northwind",
        &passed.receipt.inputs,
        &passed.receipt.filevault,
        &settings,
        passed.started_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    // Ensure token and recovery-key sentinel appear nowhere in receipt, bundle, Debug, or logs.
    let receipt_json = serde_json::to_string(&passed.receipt).unwrap();
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    let token_debug = format!("{:?}", ApiToken::new(API_TOKEN).unwrap());
    for haystack in [&receipt_json, &bundle_json, &token_debug, &logs.text()] {
        assert!(!haystack.contains(API_TOKEN), "API token leaked");
        assert!(
            !haystack.contains(RECOVERY_KEY_SENTINEL),
            "recovery key sentinel leaked"
        );
    }

    // Ensure only GET /api/v1/prism/device_information and /api/v1/prism/filevault were called,
    // and never any /secrets/ endpoint.
    let reqs = fake.requests();
    assert!(!reqs.is_empty());
    for (method, path) in &reqs {
        assert_eq!(method, "GET", "must only issue GET requests");
        assert!(
            path.starts_with(DEVICE_INFORMATION_PATH) || path.starts_with(FILEVAULT_PATH),
            "unexpected path requested: {path}"
        );
        assert!(!path.contains("/secrets/"), "must never call secrets paths");
    }

    // 2. Mixed failing fleet (Northwind): verifies every standing variant and Failed outcome.
    fake.northwind();
    let failed = observe(&cfg, &settings, deadline()).await;
    assert_eq!(failed.failure, None);
    assert_eq!(failed.health.state, HealthState::Verified);
    assert_eq!(failed.receipt.filevault.outcome, Outcome::Failed);
    assert_eq!(failed.receipt.filevault.encrypted, 1);
    assert_eq!(failed.receipt.filevault.not_encrypted, 1);
    assert_eq!(failed.receipt.filevault.key_not_escrowed, 1);
    assert_eq!(failed.receipt.filevault.missing_encryption_report, 1);
    assert_eq!(failed.receipt.filevault.missing_from_roster, 1);
    assert_eq!(failed.receipt.filevault.undecided, 2); // missing serial + stale
    assert_eq!(failed.receipt.replay(), Some(Outcome::Failed));

    let standing_of = |id: &str| {
        failed
            .receipt
            .filevault
            .computers
            .iter()
            .find(|c| c.device_id == id)
            .unwrap()
            .standing
    };
    assert_eq!(standing_of(MAC_ENCRYPTED), FileVaultStanding::Encrypted);
    assert_eq!(
        standing_of(MAC_UNENCRYPTED),
        FileVaultStanding::NotEncrypted
    );
    assert_eq!(
        standing_of(MAC_KEY_NOT_ESCROWED),
        FileVaultStanding::KeyNotEscrowed
    );
    assert_eq!(
        standing_of(MAC_MISSING_REPORT),
        FileVaultStanding::MissingEncryptionReport
    );
    assert_eq!(
        standing_of(MAC_MISSING_FROM_ROSTER),
        FileVaultStanding::MissingFromRoster
    );
    assert_eq!(
        standing_of(MAC_MISSING_SERIAL),
        FileVaultStanding::MissingSerial
    );
    assert_eq!(standing_of(MAC_STALE), FileVaultStanding::CheckinStale);
    assert_eq!(
        standing_of(MAC_EXCLUDED_BLUEPRINT),
        FileVaultStanding::OutOfScope
    );
    assert_eq!(standing_of(MAC_UNMANAGED), FileVaultStanding::OutOfScope);
    assert_eq!(standing_of(WIN_LAPTOP), FileVaultStanding::OutOfScope);
    assert_eq!(standing_of(APPLE_TV), FileVaultStanding::OutOfScope);

    let failed_check = filevault_result(
        "northwind",
        &failed.receipt.inputs,
        &failed.receipt.filevault,
        &settings,
        failed.started_at,
    );
    let verified_failed = portable::export("northwind", &failed_check)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(verified_failed.outcome, ContractOutcome::Failed);

    // 3. Unreadable listing (403 Forbidden on filevault) -> InsufficientEvidence naming FileVault.
    fake.all_passing();
    fake.set_filevault_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let denied = observe(&cfg, &settings, deadline()).await;
    assert_eq!(denied.failure, None);
    assert_eq!(denied.health.state, HealthState::Degraded);
    assert_eq!(
        denied.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        denied.receipt.inputs.missing_permissions,
        vec![FILEVAULT_PERMISSION.to_owned()]
    );
    assert_eq!(
        denied.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        denied.receipt.filevault.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );

    // 4. HTTP 401 Unauthorized -> Revoked with reason None (never MissingPermission).
    fake.set_expected_token("rotated-token-different");
    let revoked = observe(&cfg, &settings, deadline()).await;
    assert_eq!(revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(revoked.health.reason, None);
    assert!(revoked.receipt.inputs.missing_permissions.is_empty());
    assert_eq!(
        revoked.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn exact_multiple_pagination_loop_guard_and_total_shortfall() {
    let fake = FakeKandji::start().await;
    let token = ApiToken::new(API_TOKEN).unwrap();

    // 1. Exact multiple of page_limit (page_limit = 2, 4 devices across 2 full pages + empty page 3).
    fake.clear_pages();
    let p0 = vec![
        device_json(
            "d1",
            "Mac 1",
            Some("Mac"),
            Some("S1"),
            "a@x",
            "bp1",
            Some(true),
            Some(1),
        ),
        device_json(
            "d2",
            "Mac 2",
            Some("Mac"),
            Some("S2"),
            "b@x",
            "bp1",
            Some(true),
            Some(1),
        ),
    ];
    let p1 = vec![
        device_json(
            "d3",
            "Mac 3",
            Some("Mac"),
            Some("S3"),
            "c@x",
            "bp1",
            Some(true),
            Some(1),
        ),
        device_json(
            "d4",
            "Mac 4",
            Some("Mac"),
            Some("S4"),
            "d@x",
            "bp1",
            Some(true),
            Some(1),
        ),
    ];
    fake.set_device_page(0, vec![Page::ok(prism_page(0, 2, Some(4), p0.clone()))]);
    fake.set_device_page(2, vec![Page::ok(prism_page(2, 2, Some(4), p1))]);
    fake.set_device_page(4, vec![Page::ok(prism_page(4, 2, Some(4), vec![]))]);

    let client = Kandji::new(fake.origin.clone())
        .unwrap()
        .with_page_limit(2)
        .with_backoff_unit(Duration::from_millis(1));
    let listing = client.list_device_information(&token, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 4);

    // 2. Exact multiple of default MAX_PAGE_LIMIT (300 items on page 0 + empty page at offset 300).
    fake.clear_pages();
    let three_hundred: Vec<_> = (0..MAX_PAGE_LIMIT)
        .map(|i| {
            device_json(
                &format!("mac-{i:04}"),
                &format!("Mac {i}"),
                Some("Mac"),
                Some(&format!("SER{i:04}")),
                "u@x",
                "bp1",
                Some(true),
                Some(1),
            )
        })
        .collect();
    fake.set_device_page(
        0,
        vec![Page::ok(prism_page(
            0,
            MAX_PAGE_LIMIT,
            Some(MAX_PAGE_LIMIT),
            three_hundred,
        ))],
    );
    fake.set_device_page(
        MAX_PAGE_LIMIT,
        vec![Page::ok(prism_page(
            MAX_PAGE_LIMIT,
            MAX_PAGE_LIMIT,
            Some(MAX_PAGE_LIMIT),
            vec![],
        ))],
    );
    let default_client = Kandji::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let full = default_client
        .list_device_information(&token, deadline())
        .await;
    assert_eq!(full.error, None);
    assert_eq!(full.items.len(), MAX_PAGE_LIMIT);

    // 3. Loop protection: server repeats identical full page on offset=2 -> PaginationGap.
    fake.clear_pages();
    fake.set_device_page(0, vec![Page::ok(prism_page(0, 2, Some(4), p0.clone()))]);
    fake.set_device_page(2, vec![Page::ok(prism_page(2, 2, Some(4), p0.clone()))]);
    let looped = client.list_device_information(&token, deadline()).await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));

    // 4. Total shortfall on short page -> PaginationGap.
    fake.clear_pages();
    fake.set_device_page(
        0,
        vec![Page::ok(prism_page(0, 2, Some(5), vec![p0[0].clone()]))],
    );
    let short = client.list_device_information(&token, deadline()).await;
    assert_eq!(short.error, Some(SourceError::PaginationGap));

    // 5. Defensive deserialization: non-boolean RawFileVault.status -> InvalidResponse (no panic).
    fake.clear_pages();
    fake.set_filevault_page(
        0,
        vec![Page::ok(prism_page(
            0,
            2,
            Some(1),
            vec![json!({
                "device_id": "bad-status",
                "status": "enabled"
            })],
        ))],
    );
    let bad = client.list_filevault(&token, deadline()).await;
    assert_eq!(bad.error, Some(SourceError::InvalidResponse));

    // 6. HTTP 429 retries honoring Ratelimit-Reset and succeeds on retry.
    fake.clear_pages();
    fake.set_device_page(
        0,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("Ratelimit-Reset", "0"),
            Page::ok(prism_page(0, 2, Some(1), vec![p0[0].clone()])),
        ],
    );
    let retried = client.list_device_information(&token, deadline()).await;
    assert_eq!(retried.error, None);
    assert_eq!(retried.items.len(), 1);
}

#[tokio::test]
async fn redirect_is_refused_without_forwarding_bearer_token() {
    async fn target_route(State(hits): State<Arc<Mutex<usize>>>) -> StatusCode {
        *hits.lock().unwrap() += 1;
        StatusCode::OK
    }

    async fn redirect_route(
        State(dest): State<String>,
        _method: Method,
        _uri: Uri,
        _headers: HeaderMap,
    ) -> axum::response::Response {
        let mut resp = StatusCode::FOUND.into_response();
        resp.headers_mut()
            .insert(header::LOCATION, dest.parse().unwrap());
        resp
    }

    let target_hits = Arc::new(Mutex::new(0usize));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_handler = target_route.with_state(target_hits.clone());
    tokio::spawn(async move {
        axum::serve(target_listener, target_handler.into_make_service())
            .await
            .unwrap();
    });

    let redirect_to = format!("http://{target_addr}/steal");
    let source_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source_origin =
        Url::parse(&format!("http://{}", source_listener.local_addr().unwrap())).unwrap();
    let source_handler = redirect_route.with_state(redirect_to);
    tokio::spawn(async move {
        axum::serve(source_listener, source_handler.into_make_service())
            .await
            .unwrap();
    });

    let (_dir, path) = token_file();
    let cfg = Config::with_origin_for_test("northwind", source_origin, path);
    let collected = observe(&cfg, &filevault_test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::Unavailable));
    assert_eq!(
        *target_hits.lock().unwrap(),
        0,
        "redirect target must never receive a request or Bearer token"
    );
}

#[test]
fn standing_precedence_missing_serial_and_portable_tamper_detection() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let two_days_ago = observed_at - chrono::Duration::days(2);
    let ten_days_ago = observed_at - chrono::Duration::days(10);

    // Mixed fleet: fresh unencrypted Mac with NO serial number -> Failed (NotEncrypted precedes MissingSerial).
    let inputs = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: FileVaultParameters {
            excluded_blueprint_ids: Vec::new(),
            max_days_since_last_checkin: Some(7),
        },
        missing_permissions: Vec::new(),
        expected_total_devices: Some(2),
        devices: vec![
            DeviceInfo {
                device_id: "unenc-no-serial".to_owned(),
                name: Some("Unencrypted No Serial".to_owned()),
                host_name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: None,
                blueprint_name: None,
                serial_number: None,
                os_version: Some("macOS 15.1".to_owned()),
                mdm_enabled: Some(true),
                last_checkin: Some(two_days_ago),
                last_checkin_mdm: None,
                last_checkin_agent: None,
                last_collected_at: None,
            },
            DeviceInfo {
                device_id: "enc-no-serial".to_owned(),
                name: Some("Encrypted No Serial".to_owned()),
                host_name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: None,
                blueprint_name: None,
                serial_number: Some("   ".to_owned()),
                os_version: Some("macOS 15.1".to_owned()),
                mdm_enabled: Some(true),
                last_checkin: None,
                last_checkin_mdm: Some(two_days_ago),
                last_checkin_agent: None,
                last_collected_at: None,
            },
        ],
        device_information_error: None,
        expected_total_filevault: Some(2),
        filevault: vec![
            FileVaultRecord {
                device_id: "unenc-no-serial".to_owned(),
                name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: None,
                blueprint_name: None,
                serial_number: None,
                status: Some(false),
                key_type: None,
                key_escrowed: Some(false),
                regeneration_needed: None,
                last_checkin: None,
                last_collected_at: None,
            },
            FileVaultRecord {
                device_id: "enc-no-serial".to_owned(),
                name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: None,
                blueprint_name: None,
                serial_number: None,
                status: Some(true),
                key_type: None,
                key_escrowed: Some(true),
                regeneration_needed: None,
                last_checkin: None,
                last_collected_at: None,
            },
        ],
        filevault_error: None,
    };
    let assessed = assess_filevault(&inputs);
    assert_eq!(assessed.outcome, Outcome::Failed);
    let unenc = assessed
        .computers
        .iter()
        .find(|c| c.device_id == "unenc-no-serial")
        .unwrap();
    assert_eq!(unenc.standing, FileVaultStanding::NotEncrypted);
    let enc_missing_serial = assessed
        .computers
        .iter()
        .find(|c| c.device_id == "enc-no-serial")
        .unwrap();
    assert_eq!(
        enc_missing_serial.standing,
        FileVaultStanding::MissingSerial
    );

    // Setting-tamper detection: mutating max_days_since_last_checkin in a portable bundle must fail.
    let passing_inputs = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: FileVaultParameters {
            excluded_blueprint_ids: Vec::new(),
            max_days_since_last_checkin: Some(14),
        },
        missing_permissions: Vec::new(),
        expected_total_devices: Some(1),
        devices: vec![DeviceInfo {
            device_id: "mac-1".to_owned(),
            name: Some("Mac 1".to_owned()),
            host_name: None,
            device_family: Some("Mac".to_owned()),
            user_email: None,
            blueprint_id: None,
            blueprint_name: None,
            serial_number: Some("C02MAC001".to_owned()),
            os_version: Some("macOS 15.1".to_owned()),
            mdm_enabled: Some(true),
            last_checkin: Some(ten_days_ago),
            last_checkin_mdm: None,
            last_checkin_agent: None,
            last_collected_at: None,
        }],
        device_information_error: None,
        expected_total_filevault: Some(1),
        filevault: vec![FileVaultRecord {
            device_id: "mac-1".to_owned(),
            name: None,
            device_family: Some("Mac".to_owned()),
            user_email: None,
            blueprint_id: None,
            blueprint_name: None,
            serial_number: Some("C02MAC001".to_owned()),
            status: Some(true),
            key_type: None,
            key_escrowed: Some(true),
            regeneration_needed: None,
            last_checkin: Some(ten_days_ago),
            last_collected_at: None,
        }],
        filevault_error: None,
    };
    let passing_settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters).with(
        MAX_DAYS_SINCE_LAST_CHECKIN.key,
        SettingValue::Days { days: 14 },
    );
    let receipt = Receipt::new(passing_inputs.clone());
    assert_eq!(receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(receipt.replay(), Some(Outcome::Passed));

    let check = filevault_result(
        "northwind",
        &passing_inputs,
        &receipt.filevault,
        &passing_settings,
        observed_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    assert!(bundle.replay_judged(RULES, &JUDGES).is_ok());

    // Tamper max_days_since_last_checkin from 14 -> 7 (readdressed so only the judge catches it).
    let mut tampered_doc = bundle.record.clone();
    for entry in tampered_doc["settings"].as_array_mut().unwrap() {
        if entry["key"] == MAX_DAYS_SINCE_LAST_CHECKIN.key {
            entry["value"] = json!({"kind": "days", "days": 7});
        }
    }
    let tampered_bundle = readdressed_bundle("northwind", tampered_doc);
    assert!(
        tampered_bundle.replay_judged(RULES, &JUDGES).is_err(),
        "mutating max_days_since_last_checkin must be rejected by portable replay"
    );

    // Tamper outcome Passed -> Failed (readdressed).
    let mut tampered_outcome = bundle.record.clone();
    tampered_outcome["outcome"] = json!("failed");
    assert!(
        readdressed_bundle("northwind", tampered_outcome)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Unset max_days_since_last_checkin -> SettingNotSet + blocking_settings.
    let mut unset_inputs = passing_inputs;
    unset_inputs.parameters.max_days_since_last_checkin = None;
    let unset_settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters);
    let unset_receipt = Receipt::new(unset_inputs.clone());
    assert_eq!(
        unset_receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset_receipt.filevault.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    let unset_check = filevault_result(
        "northwind",
        &unset_inputs,
        &unset_receipt.filevault,
        &unset_settings,
        observed_at,
    );
    assert!(unset_check.collection().coverage.complete_for_connection());
    assert_eq!(
        unset_check.blocking_settings(),
        vec![MAX_DAYS_SINCE_LAST_CHECKIN.key.to_owned()]
    );
    let verified_unset = portable::export("northwind", &unset_check)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(
        verified_unset.outcome,
        ContractOutcome::InsufficientEvidence
    );
}

#[test]
fn large_fleet_trims_under_max_bytes_and_replays_cleanly() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let recent = observed_at - chrono::Duration::hours(4);
    let count = 550usize;
    let mut devices = Vec::with_capacity(count);
    let mut filevault = Vec::with_capacity(count);
    for i in 0..count {
        let id = format!("dev-{i:04}");
        let serial = format!("C02LARGE{i:04}");
        devices.push(DeviceInfo {
            device_id: id.clone(),
            name: Some(format!("Engineering MacBook Pro {i:04}")),
            host_name: Some(format!("mac-{i:04}.corp.example")),
            device_family: Some("Mac".to_owned()),
            user_email: Some(format!("engineer{i:04}@northwind.example")),
            blueprint_id: Some(STANDARD_BLUEPRINT_ID.to_owned()),
            blueprint_name: Some("Standard Engineering".to_owned()),
            serial_number: Some(serial.clone()),
            os_version: Some("macOS 15.1.1".to_owned()),
            mdm_enabled: Some(true),
            last_checkin: Some(recent),
            last_checkin_mdm: None,
            last_checkin_agent: None,
            last_collected_at: Some(recent),
        });
        filevault.push(FileVaultRecord {
            device_id: id,
            name: Some(format!("Engineering MacBook Pro {i:04}")),
            device_family: Some("Mac".to_owned()),
            user_email: Some(format!("engineer{i:04}@northwind.example")),
            blueprint_id: Some(STANDARD_BLUEPRINT_ID.to_owned()),
            blueprint_name: Some("Standard Engineering".to_owned()),
            serial_number: Some(serial),
            status: Some(i >= 2), // first 2 Macs unencrypted
            key_type: Some("Personal Recovery Key".to_owned()),
            key_escrowed: Some(i >= 2),
            regeneration_needed: Some(false),
            last_checkin: Some(recent),
            last_collected_at: Some(recent),
        });
    }
    let params = filevault_parameters();
    let settings = filevault_settings_from(&params);
    let inputs = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: params,
        missing_permissions: Vec::new(),
        expected_total_devices: Some(count),
        devices,
        device_information_error: None,
        expected_total_filevault: Some(count),
        filevault,
        filevault_error: None,
    };
    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.filevault.outcome, Outcome::Failed);
    assert_eq!(receipt.filevault.not_encrypted, 2);
    assert_eq!(receipt.filevault.encrypted, 548);

    let check = filevault_result(
        "northwind",
        &inputs,
        &receipt.filevault,
        &settings,
        observed_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "portable bundle {} exceeded MAX_BYTES {}",
        bytes.len(),
        portable::MAX_BYTES
    );
    let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);

    let keys: Vec<&str> = bundle.record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|obs| obs["key"].as_str())
        .collect();
    assert!(keys.contains(&"devices-not-listed"));
    assert!(keys.contains(&"device-dev-0000"));
    assert!(keys.contains(&"device-dev-0001"));
}

#[test]
fn device_roster_marks_incomplete_on_unknown_management_or_permission_gap() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let unknown_mgmt = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: FileVaultParameters::default(),
        missing_permissions: Vec::new(),
        expected_total_devices: Some(1),
        devices: vec![DeviceInfo {
            device_id: "d1".to_owned(),
            name: Some("Mac 1".to_owned()),
            host_name: None,
            device_family: Some("Mac".to_owned()),
            user_email: None,
            blueprint_id: None,
            blueprint_name: None,
            serial_number: Some("C02S1".to_owned()),
            os_version: None,
            mdm_enabled: None,
            last_checkin: None,
            last_checkin_mdm: None,
            last_checkin_agent: None,
            last_collected_at: None,
        }],
        device_information_error: None,
        expected_total_filevault: None,
        filevault: Vec::new(),
        filevault_error: None,
    };
    let roster = device_roster(&unknown_mgmt);
    assert!(!roster.complete);
    assert!(roster.devices.is_empty());

    let missing_perm = Inputs {
        missing_permissions: vec![DEVICE_INFO_PERMISSION.to_owned()],
        devices: vec![],
        ..unknown_mgmt
    };
    let roster = device_roster(&missing_perm);
    assert!(!roster.complete);
    assert!(roster.devices.is_empty());
    assert_eq!(EXCLUDED_BLUEPRINT_IDS.key, "excluded_blueprint_ids");
}

#[test]
fn assess_filevault_normalizes_hand_constructed_excluded_blueprint_ids() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let recent = observed_at - chrono::Duration::hours(2);
    let inputs = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: FileVaultParameters {
            excluded_blueprint_ids: vec![
                "  BP-LAB-UPPER  ".to_owned(),
                "invalid blueprint id".to_owned(),
            ],
            max_days_since_last_checkin: Some(7),
        },
        missing_permissions: Vec::new(),
        expected_total_devices: Some(2),
        devices: vec![
            DeviceInfo {
                device_id: "mac-pass".to_owned(),
                name: Some("Eng Mac".to_owned()),
                host_name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: Some(STANDARD_BLUEPRINT_ID.to_owned()),
                blueprint_name: None,
                serial_number: Some("C02PASS1".to_owned()),
                os_version: Some("macOS 15.1".to_owned()),
                mdm_enabled: Some(true),
                last_checkin: Some(recent),
                last_checkin_mdm: None,
                last_checkin_agent: None,
                last_collected_at: None,
            },
            DeviceInfo {
                device_id: "mac-excluded".to_owned(),
                name: Some("Lab Mac".to_owned()),
                host_name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: Some("bp-lab-upper".to_owned()),
                blueprint_name: None,
                serial_number: Some("C02LAB2".to_owned()),
                os_version: Some("macOS 15.1".to_owned()),
                mdm_enabled: Some(true),
                last_checkin: Some(recent),
                last_checkin_mdm: None,
                last_checkin_agent: None,
                last_collected_at: None,
            },
        ],
        device_information_error: None,
        expected_total_filevault: Some(2),
        filevault: vec![
            FileVaultRecord {
                device_id: "mac-pass".to_owned(),
                name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: Some(STANDARD_BLUEPRINT_ID.to_owned()),
                blueprint_name: None,
                serial_number: Some("C02PASS1".to_owned()),
                status: Some(true),
                key_type: None,
                key_escrowed: Some(true),
                regeneration_needed: None,
                last_checkin: Some(recent),
                last_collected_at: None,
            },
            FileVaultRecord {
                device_id: "mac-excluded".to_owned(),
                name: None,
                device_family: Some("Mac".to_owned()),
                user_email: None,
                blueprint_id: Some("BP-LAB-UPPER".to_owned()),
                blueprint_name: None,
                serial_number: Some("C02LAB2".to_owned()),
                status: Some(false),
                key_type: None,
                key_escrowed: Some(false),
                regeneration_needed: None,
                last_checkin: Some(recent),
                last_collected_at: None,
            },
        ],
        filevault_error: None,
    };

    let assessment = assess_filevault(&inputs);
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.in_scope, 1);
    assert_eq!(assessment.encrypted, 1);
    assert_eq!(
        assessment
            .computers
            .iter()
            .find(|c| c.device_id == "mac-excluded")
            .unwrap()
            .standing,
        FileVaultStanding::OutOfScope
    );

    let settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters)
        .with(
            EXCLUDED_BLUEPRINT_IDS.key,
            SettingValue::Names {
                names: vec!["bp-lab-upper".to_owned()],
            },
        )
        .with(
            MAX_DAYS_SINCE_LAST_CHECKIN.key,
            SettingValue::Days { days: 7 },
        );
    let check = filevault_result("northwind", &inputs, &assessment, &settings, observed_at);
    let verified = portable::export("northwind", &check)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);
}

#[tokio::test]
async fn prism_pagination_honors_server_clamped_limit_and_deduplicates_overlapping_pages() {
    let fake = FakeKandji::start().await;
    let token = ApiToken::new(API_TOKEN).unwrap();
    let default_client = Kandji::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));

    // 1. Server clamps limit to 2 with total = null while client requests default page_limit (300):
    //    must continue to offset=2 and collect all 3 items cleanly.
    fake.clear_pages();
    let p0 = vec![
        device_json(
            "d1",
            "Mac 1",
            Some("Mac"),
            Some("S1"),
            "a@x",
            "bp1",
            Some(true),
            Some(1),
        ),
        device_json(
            "d2",
            "Mac 2",
            Some("Mac"),
            Some("S2"),
            "b@x",
            "bp1",
            Some(true),
            Some(1),
        ),
    ];
    let p1 = vec![device_json(
        "d3",
        "Mac 3",
        Some("Mac"),
        Some("S3"),
        "c@x",
        "bp1",
        Some(true),
        Some(1),
    )];
    fake.set_device_page(0, vec![Page::ok(prism_page(0, 2, None, p0.clone()))]);
    fake.set_device_page(2, vec![Page::ok(prism_page(2, 2, None, p1))]);

    let listing = default_client
        .list_device_information(&token, deadline())
        .await;
    assert_eq!(listing.error, None);
    let ids: Vec<&str> = listing.items.iter().map(|d| d.device_id.as_str()).collect();
    assert_eq!(ids, vec!["d1", "d2", "d3"]);

    // 2. Overlapping device_id across pages produces no duplicate entries in listing.items.
    fake.clear_pages();
    let p1_overlap = vec![
        device_json(
            "d2",
            "Mac 2 (overlap)",
            Some("Mac"),
            Some("S2"),
            "b@x",
            "bp1",
            Some(true),
            Some(1),
        ),
        device_json(
            "d3",
            "Mac 3",
            Some("Mac"),
            Some("S3"),
            "c@x",
            "bp1",
            Some(true),
            Some(1),
        ),
    ];
    fake.set_device_page(0, vec![Page::ok(prism_page(0, 2, Some(3), p0))]);
    fake.set_device_page(2, vec![Page::ok(prism_page(2, 2, Some(3), p1_overlap))]);
    fake.set_device_page(4, vec![Page::ok(prism_page(4, 2, Some(3), vec![]))]);

    let deduped = default_client
        .list_device_information(&token, deadline())
        .await;
    assert_eq!(deduped.error, None);
    let deduped_ids: Vec<&str> = deduped.items.iter().map(|d| d.device_id.as_str()).collect();
    assert_eq!(deduped_ids, vec!["d1", "d2", "d3"]);
}

#[tokio::test]
async fn response_body_timeout_after_rate_limit_retry_classifies_as_rate_limited() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let done = Arc::new(tokio::sync::Notify::new());
    let server_done = done.clone();
    tokio::spawn(async move {
        // Request 1: HTTP 429 with Retry-After: 0.
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
        // Request 2: HTTP 200 OK headers with an unfinished body so response.bytes() hits deadline.
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{",
                )
                .await;
            let _ = socket.flush().await;
            server_done.notified().await;
        }
    });

    let token = ApiToken::new(API_TOKEN).unwrap();
    let client = Kandji::new(origin)
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    let listing = client.list_device_information(&token, short_deadline).await;
    done.notify_one();
    assert_eq!(listing.error, Some(SourceError::RateLimited));
}

#[test]
fn mixed_permission_denied_and_rate_limited_emits_both_observations() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let params = filevault_parameters();
    let settings = filevault_settings_from(&params);
    let inputs = Inputs {
        api_host: "northwind.api.kandji.io".to_owned(),
        observed_at,
        parameters: params,
        missing_permissions: vec![DEVICE_INFO_PERMISSION.to_owned()],
        expected_total_devices: None,
        devices: Vec::new(),
        device_information_error: Some(SourceError::PermissionDenied),
        expected_total_filevault: None,
        filevault: Vec::new(),
        filevault_error: Some(SourceError::RateLimited),
    };
    let assessment = assess_filevault(&inputs);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert!(
        assessment
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        assessment
            .coverage_reasons
            .contains(&CoverageReason::RateLimit)
    );

    let result = filevault_result("northwind", &inputs, &assessment, &settings, observed_at);
    let obs = result.observations();
    assert!(
        obs.iter().any(|o| o.key == "permission-device-information"),
        "expected permission-device-information observation in {obs:?}"
    );
    assert!(
        obs.iter()
            .any(|o| o.key == "collection-error-filevault" && o.detail.contains("rate limited")),
        "expected collection-error-filevault rate-limit observation in {obs:?}"
    );

    // Shared pre-endpoint error (e.g. Authentication on both endpoints) emits a single concise
    // collection-error observation.
    let auth_inputs = Inputs {
        missing_permissions: Vec::new(),
        device_information_error: Some(SourceError::Authentication),
        filevault_error: Some(SourceError::Authentication),
        ..inputs
    };
    let auth_assessment = assess_filevault(&auth_inputs);
    let auth_result = filevault_result(
        "northwind",
        &auth_inputs,
        &auth_assessment,
        &settings,
        observed_at,
    );
    let auth_error_keys: Vec<&str> = auth_result
        .observations()
        .iter()
        .filter(|o| o.key.starts_with("collection-error"))
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(auth_error_keys, vec!["collection-error"]);
}
