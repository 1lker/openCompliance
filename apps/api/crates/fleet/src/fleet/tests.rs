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
    client::{ApiToken, Fleet, HOSTS_PATH},
    deadline, observe,
    rules::{
        ENCRYPTION_PARAMETERS, ENCRYPTION_RULE, EncryptionStanding, Host, Inputs, JUDGES,
        MAX_DAYS_SINCE_LAST_SEEN, Outcome, RULES, Receipt, SourceError, assess, device_roster,
        encryption_result, fleet_platform, real_serial,
    },
    team_id,
    test_support::{
        API_TOKEN, FakeFleet, IPHONE, LINUX_UNENCRYPTED, MAC_ENCRYPTED, MAC_NEW_RECORD,
        MAC_NOT_REPORTED, MAC_OLD_RECORD, MAC_STALE, MAC_UNENCRYPTED, OTHER_TEAM_MAC, Page,
        SECRET_SENTINEL, TEAM, UNKNOWN_PLATFORM, WINDOWS_ENCRYPTED, host_json, hosts_page,
        parameters, settings_from, test_settings, token_file, token_file_with,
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

fn team_config(fake: &FakeFleet, team: Option<u64>) -> (tempfile::TempDir, Arc<Config>) {
    let (dir, path) = token_file();
    let fleet = Fleet::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(1));
    let config = Config::with_client_for_test("northwind", "fleet.fixture", team, path, fleet);
    (dir, config)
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
        check_id: format!("{}-{hex}", ENCRYPTION_RULE.check_prefix),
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

#[test]
fn api_origin_takes_any_https_server_with_a_dns_name() {
    for (valid, host) in [
        ("https://fleet.northwind.example", "fleet.northwind.example"),
        (
            "https://Fleet.Northwind.example/",
            "fleet.northwind.example",
        ),
        (
            "https://northwind.cloud.fleetdm.com",
            "northwind.cloud.fleetdm.com",
        ),
        (
            "https://fleet.northwind.example:8443",
            "fleet.northwind.example",
        ),
    ] {
        let parsed = api_origin(valid).unwrap_or_else(|| panic!("expected valid: {valid}"));
        assert_eq!(parsed.host_str(), Some(host));
    }
    for invalid in [
        "",
        "http://fleet.northwind.example",
        "https://127.0.0.1",
        "https://[::1]",
        "https://localhost",
        "https://fleet.localhost",
        "https://fleet.local",
        "https://fleet",
        "https://user:pass@fleet.northwind.example",
        "https://fleet.northwind.example/api/v1",
        "https://fleet.northwind.example?x=1",
        "https://fleet.northwind.example#frag",
    ] {
        assert!(api_origin(invalid).is_none(), "must reject: {invalid}");
    }
}

#[test]
fn team_ids_are_positive_whole_numbers() {
    assert_eq!(team_id("7"), Some(7));
    assert_eq!(team_id(" 42 "), Some(42));
    for invalid in ["", "0", "-1", "1.5", "seven", "99999999999999999999"] {
        assert_eq!(team_id(invalid), None, "must reject {invalid}");
    }
}

#[test]
fn config_refuses_demo_and_checks_every_setting() {
    let (_dir, file) = token_file();
    let path = file.display().to_string();
    let valid = [
        ("OPEN_COMPLIANCE_FLEET_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_FLEET_URL",
            "https://fleet.northwind.example:8443",
        ),
        ("OPEN_COMPLIANCE_FLEET_TEAM_ID", "7"),
        ("OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE", &path),
    ];
    assert!(
        Config::from_settings(&policy(false), true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    assert!(Config::from_settings(&policy(true), true, lookup(&valid)).is_err());
    let config = Config::from_settings(&policy(false), true, lookup(&valid))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.api_host(), "fleet.northwind.example:8443");
    assert_eq!(config.team_id(), Some(7));
    assert!(!format!("{config:?}").contains(API_TOKEN));

    let without_team = [valid[0], valid[1], valid[3]];
    let config = Config::from_settings(&policy(false), true, lookup(&without_team))
        .unwrap()
        .unwrap();
    assert_eq!(config.team_id(), None);

    let bad_team = [
        valid[0],
        valid[1],
        ("OPEN_COMPLIANCE_FLEET_TEAM_ID", "all"),
        valid[3],
    ];
    assert!(Config::from_settings(&policy(false), true, lookup(&bad_team)).is_err());
    let demo = [
        ("OPEN_COMPLIANCE_FLEET_WORKSPACE", "demo"),
        valid[1],
        valid[3],
    ];
    assert!(Config::from_settings(&policy(false), true, lookup(&demo)).is_err());
    let no_token = [valid[0], valid[1]];
    assert!(Config::from_settings(&policy(false), true, lookup(&no_token)).is_err());
}

#[test]
fn platforms_and_serials_map_like_fleet_reports_them() {
    assert_eq!(fleet_platform(Some("darwin")), Platform::Macos);
    assert_eq!(fleet_platform(Some("windows")), Platform::Windows);
    for linux in [
        "ubuntu",
        "rhel",
        "debian",
        "amzn",
        "arch",
        "opensuse-leap",
        "fedora",
    ] {
        assert_eq!(fleet_platform(Some(linux)), Platform::Linux, "{linux}");
    }
    assert_eq!(fleet_platform(Some("chrome")), Platform::Chromeos);
    assert_eq!(fleet_platform(Some("ipados")), Platform::Ipados);
    assert_eq!(fleet_platform(Some("")), Platform::Other);
    assert_eq!(fleet_platform(None), Platform::Other);
    assert_eq!(real_serial(Some(" c02abc ")), Some("C02ABC".to_owned()));
    for placeholder in ["", "0", "To Be Filled By O.E.M.", "Default string"] {
        assert_eq!(real_serial(Some(placeholder)), None, "{placeholder}");
    }
}

#[tokio::test]
async fn unreadable_token_files_never_call_fleet() {
    let fake = FakeFleet::start().await;
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real-token");
    std::fs::write(&real, format!("{API_TOKEN}\n")).unwrap();
    let link = dir.path().join("symlink-token");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let oversized = dir.path().join("oversized-token");
    let limit = usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap();
    std::fs::write(&oversized, "a".repeat(limit + 1)).unwrap();
    let (_spaces_dir, spaces) = token_file_with("token with spaces");
    for path in [
        dir.path().join("missing"),
        link,
        dir.path().to_owned(),
        oversized,
        spaces,
    ] {
        let config = Config::with_origin_for_test("northwind", fake.origin.clone(), path);
        let collected = observe(&config, &test_settings(), deadline()).await;
        assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert!(!device_roster(&collected.receipt.inputs).complete);
    }
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn mixed_fleet_fails_and_every_standing_is_named() {
    let fake = FakeFleet::start().await;
    let (_dir, config) = team_config(&fake, Some(TEAM));
    let settings = test_settings();
    let logs = CaptureBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = observe(&config, &settings, deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(
        (
            assessment.in_scope,
            assessment.encrypted,
            assessment.not_encrypted,
            assessment.undecided
        ),
        (8, 3, 2, 3)
    );
    assert_eq!(collected.receipt.replay(), Some(Outcome::Failed));
    let standing_of = |id: u64| {
        assessment
            .hosts
            .iter()
            .find(|host| host.host_id == id)
            .unwrap()
            .standing
    };
    for (id, standing) in [
        (MAC_ENCRYPTED, EncryptionStanding::Encrypted),
        (MAC_UNENCRYPTED, EncryptionStanding::NotEncrypted),
        (MAC_NOT_REPORTED, EncryptionStanding::NotReported),
        (MAC_STALE, EncryptionStanding::Stale),
        (WINDOWS_ENCRYPTED, EncryptionStanding::Encrypted),
        (LINUX_UNENCRYPTED, EncryptionStanding::NotEncrypted),
        (IPHONE, EncryptionStanding::OutOfScope),
        (MAC_OLD_RECORD, EncryptionStanding::Superseded),
        (MAC_NEW_RECORD, EncryptionStanding::Encrypted),
        (UNKNOWN_PLATFORM, EncryptionStanding::PlatformUnknown),
        (OTHER_TEAM_MAC, EncryptionStanding::OutOfScope),
    ] {
        assert_eq!(standing_of(id), standing, "host {id}");
    }

    // The roster holds the team's machines once each: no duplicate, no other team.
    let roster = device_roster(&collected.receipt.inputs);
    assert!(roster.complete);
    let ids: Vec<String> = roster.devices.iter().map(|d| d.id.clone()).collect();
    assert!(ids.contains(&MAC_NEW_RECORD.to_string()));
    assert!(!ids.contains(&MAC_OLD_RECORD.to_string()));
    assert!(!ids.contains(&OTHER_TEAM_MAC.to_string()));
    assert!(ids.contains(&IPHONE.to_string()));
    assert_eq!(roster.devices.len(), 9);

    let check = encryption_result(
        "northwind",
        &collected.receipt.inputs,
        assessment,
        &settings,
        collected.started_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    assert_eq!(
        bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Failed
    );

    // Neither the token nor a secret Fleet sent appears anywhere we keep.
    let receipt = serde_json::to_string(&collected.receipt).unwrap();
    let exported = serde_json::to_string(&bundle).unwrap();
    let log_text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    for haystack in [&receipt, &exported, &log_text] {
        assert!(!haystack.contains(API_TOKEN));
        assert!(!haystack.contains(SECRET_SENTINEL));
    }
    // Only GET on the hosts listing, filtered to the team.
    let requests = fake.requests();
    assert!(!requests.is_empty());
    for (method, path) in &requests {
        assert_eq!(method, "GET");
        assert!(path.starts_with(HOSTS_PATH), "{path}");
        assert!(path.contains("team_id=7"), "{path}");
    }
}

#[tokio::test]
async fn passing_fleet_passes_and_replays() {
    let fake = FakeFleet::start().await;
    fake.all_passing();
    let (_dir, config) = team_config(&fake, Some(TEAM));
    let settings = test_settings();
    let collected = observe(&config, &settings, deadline()).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.in_scope, 2);
    let check = encryption_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &settings,
        collected.started_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    assert_eq!(
        bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Passed
    );

    // Without a team every host counts, so the other team's unencrypted Mac fails the check.
    let (_dir, everyone) = team_config(&fake, None);
    let all = observe(&everyone, &settings, deadline()).await;
    assert_eq!(all.receipt.assessment.outcome, Outcome::Failed);
    assert!(
        fake.requests()
            .iter()
            .any(|(_, path)| !path.contains("team_id"))
    );

    // Excluding macOS leaves the other team's Mac out again.
    let mut excluded = parameters();
    excluded.excluded_platforms = vec!["MacOS".to_owned()];
    let all = observe(&everyone, &settings_from(&excluded), deadline()).await;
    assert_eq!(all.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(all.receipt.assessment.in_scope, 1);
}

#[tokio::test]
async fn refused_token_revokes_and_missing_role_degrades() {
    let fake = FakeFleet::start().await;
    let (_dir, config) = team_config(&fake, Some(TEAM));
    fake.set_expected_token("rotated");
    let revoked = observe(&config, &test_settings(), deadline()).await;
    assert_eq!(revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(
        revoked.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    fake.set_expected_token(API_TOKEN);
    fake.set_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let denied = observe(&config, &test_settings(), deadline()).await;
    assert_eq!(denied.failure, None);
    assert_eq!(denied.health.state, HealthState::Degraded);
    assert_eq!(
        denied.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        denied.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    fake.set_page(0, vec![Page::status(StatusCode::SERVICE_UNAVAILABLE)]);
    let down = observe(&config, &test_settings(), deadline()).await;
    assert_eq!(down.failure, Some(Failure::Unavailable));
    assert_eq!(down.health.state, HealthState::Degraded);
}

#[tokio::test]
async fn pages_until_fleet_says_no_more_and_flags_gaps() {
    let fake = FakeFleet::start().await;
    let token = ApiToken::new(API_TOKEN).unwrap();
    let fleet = Fleet::new(fake.origin.clone())
        .unwrap()
        .with_page_size(2)
        .with_backoff_unit(std::time::Duration::from_millis(1));
    let host = |id| {
        host_json(
            id,
            "darwin",
            Some(&format!("S{id}")),
            None,
            Some(0),
            Some(true),
        )
    };

    // With meta: stops on has_next_results = false, even on a full page.
    fake.clear_pages();
    fake.set_page(
        0,
        vec![Page::ok(hosts_page(vec![host(1), host(2)], Some(true)))],
    );
    fake.set_page(
        1,
        vec![Page::ok(hosts_page(vec![host(3), host(4)], Some(false)))],
    );
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.hosts.len(), 4);

    // Without meta (older Fleet): a short page ends the listing; an exact multiple reads one
    // empty page more.
    fake.clear_pages();
    fake.set_page(0, vec![Page::ok(hosts_page(vec![host(1), host(2)], None))]);
    fake.set_page(1, vec![Page::ok(hosts_page(vec![], None))]);
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.hosts.len(), 2);

    // A server that ignores `page` repeats page 0: a gap, not an endless loop.
    fake.clear_pages();
    for page in 0..3 {
        fake.set_page(
            page,
            vec![Page::ok(hosts_page(vec![host(1), host(2)], None))],
        );
    }
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, Some(SourceError::PaginationGap));
    assert_eq!(listing.hosts.len(), 2);

    // A later page failing is a gap; the first page failing is the failure itself.
    fake.clear_pages();
    fake.set_page(
        0,
        vec![Page::ok(hosts_page(vec![host(1), host(2)], Some(true)))],
    );
    fake.set_page(1, vec![Page::status(StatusCode::BAD_GATEWAY)]);
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, Some(SourceError::PaginationGap));

    // Rate limited then answered.
    fake.clear_pages();
    fake.set_page(
        0,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(hosts_page(vec![host(1)], Some(false))),
        ],
    );
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.hosts.len(), 1);

    // Malformed JSON on the first page.
    fake.clear_pages();
    fake.set_page(
        0,
        vec![Page::ok(json!({"hosts": [{"id": "not a number"}]}))],
    );
    let listing = fleet.list_hosts(&token, None, deadline()).await;
    assert_eq!(listing.error, Some(SourceError::InvalidResponse));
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
    let source_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source_origin =
        Url::parse(&format!("http://{}", source_listener.local_addr().unwrap())).unwrap();
    let source_handler = redirect_route.with_state(format!("http://{target_addr}/steal"));
    tokio::spawn(async move {
        axum::serve(source_listener, source_handler.into_make_service())
            .await
            .unwrap();
    });

    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", source_origin, path);
    let collected = observe(&config, &test_settings(), deadline()).await;
    assert_eq!(collected.failure, Some(Failure::Unavailable));
    assert_eq!(*target_hits.lock().unwrap(), 0);
}

fn host(id: u64, platform: &str, seen_days_ago: Option<i64>, encrypted: Option<bool>) -> Host {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    Host {
        id,
        hardware_serial: Some(format!("SER{id:05}")),
        name: Some(format!("Computer {id}")),
        hostname: Some(format!("computer-{id}.example")),
        platform: Some(platform.to_owned()),
        os_version: None,
        team_id: None,
        team_name: None,
        seen_time: seen_days_ago.map(|days| observed_at - chrono::Duration::days(days)),
        disk_encryption_enabled: encrypted,
    }
}

fn inputs(hosts: Vec<Host>, max_days: Option<u32>) -> Inputs {
    Inputs {
        api_host: "fleet.northwind.example".to_owned(),
        team_id: None,
        observed_at: Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap(),
        parameters: super::rules::EncryptionParameters {
            excluded_platforms: Vec::new(),
            max_days_since_last_seen: max_days,
        },
        hosts,
        hosts_error: None,
    }
}

#[test]
fn unset_window_blocks_and_portable_replay_rejects_tampering() {
    let passing = inputs(vec![host(1, "darwin", Some(10), Some(true))], Some(14));
    let settings = Settings::defaults(ENCRYPTION_PARAMETERS.parameters).with(
        MAX_DAYS_SINCE_LAST_SEEN.key,
        SettingValue::Days { days: 14 },
    );
    let receipt = Receipt::new(passing.clone());
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    let check = encryption_result(
        "northwind",
        &passing,
        &receipt.assessment,
        &settings,
        passing.observed_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    assert!(bundle.replay_judged(RULES, &JUDGES).is_ok());

    // A 7-day window makes the 10-day-old Mac stale: the judge refuses the claimed pass.
    let mut tampered = bundle.record.clone();
    for entry in tampered["settings"].as_array_mut().unwrap() {
        if entry["key"] == MAX_DAYS_SINCE_LAST_SEEN.key {
            entry["value"] = json!({"kind": "days", "days": 7});
        }
    }
    assert!(
        readdressed_bundle("northwind", tampered)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );
    let mut flipped = bundle.record.clone();
    flipped["outcome"] = json!("failed");
    assert!(
        readdressed_bundle("northwind", flipped)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    let unset = inputs(vec![host(1, "darwin", Some(1), Some(false))], None);
    let unset_receipt = Receipt::new(unset.clone());
    assert_eq!(
        unset_receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset_receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    let unset_check = encryption_result(
        "northwind",
        &unset,
        &unset_receipt.assessment,
        &Settings::defaults(ENCRYPTION_PARAMETERS.parameters),
        unset.observed_at,
    );
    assert!(unset_check.collection().coverage.complete_for_connection());
    assert_eq!(
        unset_check.blocking_settings(),
        vec![MAX_DAYS_SINCE_LAST_SEEN.key.to_owned()]
    );
}

#[test]
fn stale_failures_are_undecided_and_partial_listings_never_pass() {
    // A disabled disk seen 30 days ago is not a current failure.
    let stale = assess(&inputs(
        vec![
            host(1, "darwin", Some(0), Some(true)),
            host(2, "windows", Some(30), Some(false)),
        ],
        Some(7),
    ));
    assert_eq!(stale.outcome, Outcome::InsufficientEvidence);

    // A listing that stopped early never passes, even when every host read is encrypted.
    let mut partial = inputs(vec![host(1, "darwin", Some(0), Some(true))], Some(7));
    partial.hosts_error = Some(SourceError::PaginationGap);
    let assessment = assess(&partial);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert!(!device_roster(&partial).complete);

    // But a failure read before the gap still fails.
    partial.hosts.push(host(2, "ubuntu", Some(0), Some(false)));
    assert_eq!(assess(&partial).outcome, Outcome::Failed);

    // No computers at all (only phones) is insufficient.
    let phones = assess(&inputs(vec![host(1, "ios", Some(0), None)], Some(7)));
    assert_eq!(phones.outcome, Outcome::InsufficientEvidence);
    assert_eq!(phones.in_scope, 0);
}

#[test]
fn large_fleet_trims_under_max_bytes_and_replays_cleanly() {
    let hosts = (0..1200u64)
        .map(|id| host(id + 1, "darwin", Some(0), Some(id >= 2)))
        .collect();
    let large = inputs(hosts, Some(7));
    let settings = settings_from(&large.parameters);
    let receipt = Receipt::new(large.clone());
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.not_encrypted, 2);
    let check = encryption_result(
        "northwind",
        &large,
        &receipt.assessment,
        &settings,
        large.observed_at,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    assert!(serde_json::to_vec(&bundle).unwrap().len() <= portable::MAX_BYTES);
    assert_eq!(
        bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Failed
    );
    let keys: Vec<&str> = bundle.record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|obs| obs["key"].as_str())
        .collect();
    assert!(keys.contains(&"hosts-not-listed"));
    assert!(keys.contains(&"host-1"));
    assert!(keys.contains(&"host-2"));
}
