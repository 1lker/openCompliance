use std::{collections::HashMap, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_core::access::AccessPolicy;
use tokio::time::Instant;
use url::Url;

use super::{
    Config, PASSWORD_FILE, PLATFORM, QualysPlatform, QualysVmdrParameters, SourceError,
    USERNAME_FILE, WORKSPACE,
    client::{BasicCredentials, HOST_LIST_PATH, QualysClient, parse_detections_page},
    is_official_origin, observe,
    test_support::{
        FakeQualysVmdr, HOST_WEB_ID, HostSpec, Page, credential_files, detection_list_xml,
        host_list_xml, host_xml,
    },
};
use crate::connector_contract::health::HealthState;

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
}

fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| map.get(key).cloned()
}

fn long_deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn config_debug_redacts_secret_files_and_origin_validation_rejects_untrusted_urls() {
    let config = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (PLATFORM, "EU2"),
            (USERNAME_FILE, "/run/secrets/super-private-qualys-user"),
            (PASSWORD_FILE, "/run/secrets/super-private-qualys-pass"),
        ]),
    )
    .unwrap()
    .unwrap();
    let debug = format!("{config:?}");
    assert!(debug.contains("northwind"));
    assert!(debug.contains("Eu2"));
    assert!(!debug.contains("super-private-qualys-user"));
    assert!(!debug.contains("super-private-qualys-pass"));

    for bad in [
        "http://qualysapi.qualys.com",
        "https://evil.example",
        "https://qualysapi.qualys.com:8443",
        "https://user:pass@qualysapi.qualys.com",
        "https://qualysapi.qualys.com/api",
        "https://qualysapi.qualys.com/?foo=bar",
    ] {
        let url = Url::parse(bad).unwrap();
        assert!(!is_official_origin(&url), "should reject {bad}");
        assert!(QualysClient::new(url).is_err());
    }
}

#[test]
fn basic_credentials_validates_encodes_and_redacts_debug() {
    let creds = BasicCredentials::new("  reader_user  ", "my pass:with:colons!").unwrap();
    let debug = format!("{creds:?}");
    assert!(!debug.contains("reader_user"));
    assert!(!debug.contains("my pass"));

    assert!(BasicCredentials::new("", "pass").is_none());
    assert!(BasicCredentials::new("bad:user", "pass").is_none());
    assert!(BasicCredentials::new("bad\nuser", "pass").is_none());
    assert!(BasicCredentials::new("bad\0user", "pass").is_none());
    assert!(BasicCredentials::new("user", "").is_none());
    assert!(BasicCredentials::new("user", "bad\npass").is_none());
    assert!(BasicCredentials::new("user", "bad\0pass").is_none());
}

#[test]
fn resolve_next_url_enforces_same_origin_and_exact_path() {
    let client = QualysClient::new(QualysPlatform::Us1.api_origin()).unwrap();
    let valid = client
        .resolve_next_url(
            HOST_LIST_PATH,
            "https://qualysapi.qualys.com/api/2.0/fo/asset/host/?action=list&id_min=2000",
        )
        .unwrap();
    assert_eq!(valid.path(), HOST_LIST_PATH);

    for bad in [
        "https://evil.example/api/2.0/fo/asset/host/?id_min=2000",
        "http://qualysapi.qualys.com/api/2.0/fo/asset/host/?id_min=2000",
        "https://qualysapi.qualys.com:8443/api/2.0/fo/asset/host/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/vm/detection/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/../scan/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/%2e%2e/scan/",
        "//evil.example/api/2.0/fo/asset/host/",
        "https://user@qualysapi.qualys.com/api/2.0/fo/asset/host/",
        "relative-no-slash",
        "",
    ] {
        assert_eq!(
            client.resolve_next_url(HOST_LIST_PATH, bad),
            Err(SourceError::InvalidResponse),
            "should reject pagination URL {bad}"
        );
    }
}

#[tokio::test]
async fn client_rejects_cross_origin_looping_and_page_cap_1980_pagination() {
    // Only an open detection that could be a finding counts as unread; a fixed one does not.
    let detection = |status: &str| {
        format!(
            "<DETECTION><QID>1</QID><TYPE>Confirmed</TYPE><STATUS>{status}</STATUS></DETECTION>"
        )
    };
    let page = format!(
        "<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>7</ID><DETECTION_LIST>{}{}</DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>",
        detection("Active"),
        detection("Fixed")
    );
    let parsed = parse_detections_page(page.as_bytes()).ok().unwrap();
    assert_eq!(parsed.unread_hosts, ["7"]);

    let fake = FakeQualysVmdr::start().await;
    fake.cross_origin_1980();
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path.clone(),
        pass_path.clone(),
    );
    let observed = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(
        observed.inputs.hosts_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(observed.health.state, HealthState::Degraded);

    // Looping pagination back to exact page 1 URL -> PaginationGap.
    let now = Utc::now();
    let loop_url = format!(
        "{}api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic",
        fake.origin
    );
    fake.clear_routes();
    fake.set_hosts(vec![Page::xml(host_list_xml(
        &[host_xml(&HostSpec {
            id: HOST_WEB_ID,
            ip: "10.10.1.11",
            dns: Some("prod-web-01.corp.example"),
            netbios: None,
            os: None,
            tracking_method: "IP",
            last_vm_scanned: Some(now - ChronoDuration::hours(2)),
            last_vm_auth_scanned: None,
        })],
        Some(&loop_url),
    ))]);
    fake.set_detections(vec![Page::xml(detection_list_xml(&[], None))]);
    let looped = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(looped.inputs.hosts_error, Some(SourceError::PaginationGap));

    // Max-pages ceiling -> PaginationGap.
    fake.paginated_1980();
    let capped_client = QualysClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_max_pages(1);
    let capped_config = Config::with_client_for_test(
        "northwind",
        QualysPlatform::Us1,
        user_path,
        pass_path,
        capped_client,
    );
    let capped = observe(
        &capped_config,
        QualysVmdrParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(capped.inputs.hosts_error, Some(SourceError::PaginationGap));
    assert_eq!(
        capped.inputs.detections_error,
        Some(SourceError::PaginationGap)
    );

    use super::rules;
    use crate::test_settings::Value;
    let mut settings = rules::RuleSettings::defaults();
    settings.scanned = settings.scanned.with_for(
        rules::SCANNED_PARAMETERS.parameters,
        rules::SCAN_WINDOW_DAYS.key,
        Value::Days { days: 7 },
    );
    for key in [
        rules::SCAN_WINDOW_DAYS.key,
        rules::CRITICAL_DAYS.key,
        rules::HIGH_DAYS.key,
    ] {
        settings.sla = settings.sla.with_for(
            rules::SLA_PARAMETERS.parameters,
            key,
            Value::Days { days: 7 },
        );
    }
    fake.scan_too_old();
    let scans = observe(&config, settings.parameters(), long_deadline())
        .await
        .inputs;
    let result = rules::scanned_result(
        "northwind",
        &scans,
        &rules::assess_scanned(&scans),
        &settings.scanned,
        scans.observed_at,
    );
    assert_eq!(
        result
            .failing_resources()
            .iter()
            .map(|item| item.name.as_str())
            .collect::<Vec<_>>(),
        [super::test_support::HOST_STALE_ID]
    );

    fake.critical_and_high_past_deadline();
    let mut inputs = observe(&config, settings.parameters(), long_deadline())
        .await
        .inputs;
    let overdue = |inputs: &super::model::Inputs| {
        rules::sla_result(
            "northwind",
            inputs,
            &rules::assess_sla(inputs),
            &settings.sla,
            inputs.observed_at,
        )
    };
    let result = overdue(&inputs);
    assert_eq!(result.failing_resources().len(), 1);
    assert_eq!(
        result.failing_resources()[0].id,
        format!("host/{}", HOST_WEB_ID)
    );
    inputs.hosts_error = Some(SourceError::PaginationGap);
    assert!(overdue(&inputs).failing_resources().is_empty());
}
