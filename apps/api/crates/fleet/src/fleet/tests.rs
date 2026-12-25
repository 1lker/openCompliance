use std::sync::{Arc, Mutex};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::IntoResponse,
};
use chrono::{TimeZone, Utc};
use tokio::net::TcpListener;
use url::Url;

use super::{
    Config, Failure, api_origin,
    client::PAGE_SIZE,
    deadline, observe,
    rules::{Host, Inputs, Outcome, SourceError, assess, device_roster},
    test_support::{FakeFleet, Page, host_json, hosts_page, test_settings, token_file},
};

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

    // A host deleted while the pages are read moves another one onto the first page. A second look
    // finds it: its unencrypted disk fails the test, and the list still counts as incomplete.
    let fake = FakeFleet::start().await;
    let last = PAGE_SIZE as u64 + 1;
    let host = |id: u64| {
        let serial = format!("SER{id:05}");
        host_json(id, "darwin", Some(&serial), None, Some(0), Some(id != last))
    };
    fake.set_page(
        0,
        vec![
            Page::ok(hosts_page((1..last).map(host).collect(), Some(true))),
            Page::ok(hosts_page((2..=last).map(host).collect(), Some(true))),
        ],
    );
    fake.set_page(1, vec![Page::ok(hosts_page(Vec::new(), Some(false)))]);
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", fake.origin.clone(), path);
    let collected = observe(&config, &test_settings(), deadline()).await;
    let inputs = &collected.receipt.inputs;
    assert_eq!(inputs.hosts_error, Some(SourceError::PaginationGap));
    assert_eq!(assess(inputs).outcome, Outcome::Failed);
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

    // A last-seen time in the future is unknown, not recent; a small clock difference is not.
    let mut ahead = inputs(vec![host(1, "darwin", Some(0), Some(true))], Some(7));
    for (lead, expected) in [
        (chrono::Duration::minutes(1), Outcome::Passed),
        (chrono::Duration::hours(1), Outcome::InsufficientEvidence),
    ] {
        ahead.hosts[0].seen_time = Some(ahead.observed_at + lead);
        let check = super::rules::encryption_result(
            "northwind",
            &ahead,
            &assess(&ahead),
            &test_settings(),
            ahead.observed_at,
        );
        assert_eq!(check.outcome(), expected.contract());
        let replayed = crate::connector_contract::portable::export("northwind", &check)
            .unwrap()
            .replay_judged(super::rules::RULES, &super::rules::JUDGES)
            .unwrap();
        assert_eq!(replayed.outcome, expected.contract());
    }
    // A second record of the same computer does not turn that into a pass.
    let mut twin = host(2, "darwin", Some(0), Some(true));
    twin.hardware_serial = ahead.hosts[0].hardware_serial.clone();
    ahead.hosts.push(twin);
    assert_eq!(assess(&ahead).outcome, Outcome::InsufficientEvidence);

    // A listing that stopped early never passes, even when every host read is encrypted.
    let mut partial = inputs(vec![host(1, "darwin", Some(0), Some(true))], Some(7));
    partial.hosts_error = Some(SourceError::PaginationGap);
    let assessment = assess(&partial);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert!(!device_roster(&partial).complete);

    // But a failure read before the gap still fails.
    partial.hosts.push(host(2, "ubuntu", Some(0), Some(false)));
    assert_eq!(assess(&partial).outcome, Outcome::Failed);

    let check = |input: &Inputs| {
        super::rules::encryption_result(
            "northwind",
            input,
            &assess(input),
            &test_settings(),
            input.observed_at,
        )
    };
    assert!(check(&partial).failing_resources().is_empty());
    partial.hosts_error = None;
    partial.hosts.push(host(3, "windows", Some(0), Some(false)));
    assert_eq!(
        check(&partial)
            .failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["host/2", "host/3"]
    );
    partial.hosts.push(host(4, "darwin", Some(30), Some(false)));
    assert!(check(&partial).failing_resources().is_empty());

    // No computers at all (only phones) is insufficient.
    let phones = assess(&inputs(vec![host(1, "ios", Some(0), None)], Some(7)));
    assert_eq!(phones.outcome, Outcome::InsufficientEvidence);
    assert_eq!(phones.in_scope, 0);
}
