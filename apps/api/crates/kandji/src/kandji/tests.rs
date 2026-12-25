use std::{
    io,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::IntoResponse,
};
use open_compliance_connectors::{
    connector_contract::{
        CoverageReason, Outcome as ContractOutcome, health::HealthState, portable,
    },
    device_roster::Platform,
    secret_file::MAX_CREDENTIAL_FILE_BYTES,
};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use super::{
    Config, Failure, api_origin,
    client::{ApiToken, DEVICE_INFORMATION_PATH, FILEVAULT_PATH, FIREWALL_PATH},
    deadline, observe,
    rules::{
        FILEVAULT_PERMISSION, FileVaultStanding, JUDGES, Outcome, RULES, device_roster,
        filevault_result,
    },
    test_support::{
        API_TOKEN, APPLE_TV, FakeKandji, MAC_ENCRYPTED, MAC_EXCLUDED_BLUEPRINT,
        MAC_KEY_NOT_ESCROWED, MAC_MISSING_FROM_ROSTER, MAC_MISSING_REPORT, MAC_MISSING_SERIAL,
        MAC_STALE, MAC_UNENCRYPTED, MAC_UNMANAGED, Page, RECOVERY_KEY_SENTINEL, WIN_LAPTOP,
        filevault_test_settings, token_file, token_file_with,
    },
};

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

    // The register shows the firewall Prism states; the screen lock and antivirus stay unstated, and
    // so does the firewall of a Mac that has not checked in within the window.
    let settings_of = |inputs: &super::rules::Inputs| {
        super::rules::device_postures(inputs)
            .into_iter()
            .find(|posture| posture.device_id == MAC_ENCRYPTED)
            .map(|mac| {
                (
                    mac.disk_encrypted,
                    mac.screen_lock,
                    mac.firewall,
                    mac.antivirus,
                )
            })
            .unwrap()
    };
    assert_eq!(
        settings_of(&passed.receipt.inputs),
        (Some(true), None, Some(false), None)
    );
    let mut stale = passed.receipt.inputs.clone();
    stale.observed_at += chrono::Duration::days(365);
    assert_eq!(settings_of(&stale), (None, None, None, None));
    let mut collected_long_ago = passed.receipt.inputs.clone();
    for record in &mut collected_long_ago.firewall {
        record.last_collected_at = record
            .last_collected_at
            .map(|at| at - chrono::Duration::days(365));
    }
    assert_eq!(
        settings_of(&collected_long_ago),
        (Some(true), None, None, None)
    );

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

    // A check-in dated in the future is unknown, not recent.
    let mut ahead = passed.receipt.inputs.clone();
    for device in &mut ahead.devices {
        device.last_checkin = Some(ahead.observed_at + chrono::Duration::hours(1));
    }
    let check = filevault_result(
        "northwind",
        &ahead,
        &super::rules::assess_filevault(&ahead),
        &settings,
        passed.started_at,
    );
    assert_eq!(check.outcome(), ContractOutcome::InsufficientEvidence);
    let replayed = portable::export("northwind", &check)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(replayed.outcome, check.outcome());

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

    // Ensure only GET /api/v1/prism/device_information, /api/v1/prism/filevault and
    // /api/v1/prism/application_firewall were called, and never any /secrets/ endpoint.
    let reqs = fake.requests();
    assert!(!reqs.is_empty());
    for (method, path) in &reqs {
        assert_eq!(method, "GET", "must only issue GET requests");
        assert!(
            path.starts_with(DEVICE_INFORMATION_PATH)
                || path.starts_with(FILEVAULT_PATH)
                || path.starts_with(FIREWALL_PATH),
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

    assert!(failed_check.failing_resources().is_empty());

    // Remove the two undecided devices from both listings, keeping all four failure kinds.
    let mut inputs = failed.receipt.inputs.clone();
    inputs
        .devices
        .retain(|d| !matches!(d.device_id.as_str(), MAC_MISSING_SERIAL | MAC_STALE));
    inputs
        .filevault
        .retain(|d| !matches!(d.device_id.as_str(), MAC_MISSING_SERIAL | MAC_STALE));
    inputs.expected_total_devices = Some(inputs.devices.len());
    inputs.expected_total_filevault = Some(inputs.filevault.len());
    let check = filevault_result(
        "northwind",
        &inputs,
        &super::rules::assess_filevault(&inputs),
        &settings,
        failed.started_at,
    );
    let resources = check.failing_resources();
    assert_eq!(resources.len(), 4);
    for (id, name) in [
        (MAC_UNENCRYPTED, "Ben's MacBook Air"),
        (MAC_KEY_NOT_ESCROWED, "Cleo's MacBook Pro"),
        (MAC_MISSING_REPORT, "Dev's Mac mini"),
        (MAC_MISSING_FROM_ROSTER, "Orphan Mac"),
    ] {
        assert!(
            resources
                .iter()
                .any(|r| r.id == format!("device/{id}") && r.name == name)
        );
    }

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
