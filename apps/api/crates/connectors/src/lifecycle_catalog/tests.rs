use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde_json::{Value, json};

use super::{
    CurrencyProvenance, CurrencyStatus, DecisionProvenance, ReleaseCurrency, SupportStatus, parse,
    shipped,
};

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).expect("valid test date")
}

fn minimal_catalog_json() -> Value {
    json!({
        "formatVersion": 1,
        "catalogVersion": "2026-12-07.1",
        "note": "Test catalog for unit verification.",
        "entries": [
            {
                "id": "aws-ssm-ubuntu-24-04",
                "service": "aws-ssm",
                "vendor": "canonical",
                "platform": "Ubuntu",
                "platformAliases": [],
                "version": "24.04",
                "versionMatch": "prefix",
                "imageFamily": null,
                "licenses": [],
                "endOfSupportDate": "2029-05-31",
                "noPublishedEndDateReason": null,
                "releaseCurrency": "previous",
                "noReleaseCurrencyReason": null,
                "sourceUrl": "https://ubuntu.com/about/release-cycle",
                "dateRead": "2026-12-07"
            }
        ]
    })
}

fn parse_json(doc: &Value) -> Result<super::LifecycleCatalog, super::CatalogError> {
    parse(&serde_json::to_string(doc).expect("serialize test json"))
}

#[test]
fn rejects_third_party_and_malformed_source_urls() {
    let bad_urls = [
        "https://endoflife.date/ubuntu",
        "https://en.wikipedia.org/wiki/Ubuntu",
        "http://ubuntu.com/about/release-cycle",
        "https://user@ubuntu.com/about/release-cycle",
        "https://user:pass@ubuntu.com/about/release-cycle",
        "https://@ubuntu.com/about/release-cycle",
        "https://evil-ubuntu.com/about/release-cycle",
        "https://ubuntu.com.evil.example/about/release-cycle",
        "https://ubuntu.com/about/release-cycle ",
        " https://ubuntu.com/about/release-cycle",
        "https://ubuntu.com/about\n/release-cycle",
        "https:ubuntu.com/about/release-cycle",
        "https:/ubuntu.com/about/release-cycle",
        "https:///ubuntu.com/about/release-cycle",
        "https://\\ubuntu.com/about/release-cycle",
        "https://ubuntu.com\\@evil.com/about/release-cycle",
        "https://ubuntu.com\\about/release-cycle",
        "https://127.0.0.1/about/release-cycle",
        "https://ubuntu.com:0/about/release-cycle",
        "https://localhost/about/release-cycle",
        "https://",
    ];
    for url in bad_urls {
        let mut doc = minimal_catalog_json();
        doc["entries"][0]["sourceUrl"] = json!(url);
        assert!(
            parse_json(&doc).is_err(),
            "sourceUrl {url:?} must be rejected"
        );
    }

    let mut valid_subdomain = minimal_catalog_json();
    valid_subdomain["entries"][0]["sourceUrl"] =
        json!("https://lists.ubuntu.com/archives/ubuntu-announce/2025-May/000312.html");
    assert!(parse_json(&valid_subdomain).is_ok());
}

#[test]
fn rejects_release_currency_and_new_service_schema_violations() {
    // OS entry with both releaseCurrency and noReleaseCurrencyReason fails.
    let mut both = minimal_catalog_json();
    both["entries"][0]["releaseCurrency"] = json!("latest");
    both["entries"][0]["noReleaseCurrencyReason"] = json!("Not applicable.");
    assert!(parse_json(&both).is_err());

    // OS entry with neither releaseCurrency nor noReleaseCurrencyReason fails.
    let mut neither = minimal_catalog_json();
    neither["entries"][0]["releaseCurrency"] = Value::Null;
    neither["entries"][0]["noReleaseCurrencyReason"] = Value::Null;
    assert!(parse_json(&neither).is_err());

    // Non-OS runtime entry with releaseCurrency fails.
    let mut runtime_currency = minimal_catalog_json();
    runtime_currency["entries"][0]["id"] = json!("azure-aks-1-35-bad");
    runtime_currency["entries"][0]["service"] = json!("azure-runtime");
    runtime_currency["entries"][0]["vendor"] = json!("microsoft");
    runtime_currency["entries"][0]["platform"] = json!("aks");
    runtime_currency["entries"][0]["version"] = json!("aks:1.35");
    runtime_currency["entries"][0]["sourceUrl"] =
        json!("https://learn.microsoft.com/en-us/azure/aks/supported-kubernetes-versions");
    assert!(parse_json(&runtime_currency).is_err());

    // Azure runtime AKS missing `aks:` prefix fails.
    let mut bad_aks = runtime_currency.clone();
    bad_aks["entries"][0]["releaseCurrency"] = Value::Null;
    bad_aks["entries"][0]["version"] = json!("1.35");
    assert!(parse_json(&bad_aks).is_err());

    // Azure runtime invalid platform fails.
    let mut bad_azure_rt_plat = runtime_currency.clone();
    bad_azure_rt_plat["entries"][0]["releaseCurrency"] = Value::Null;
    bad_azure_rt_plat["entries"][0]["platform"] = json!("container-apps");
    assert!(parse_json(&bad_azure_rt_plat).is_err());

    // Entra device invalid platform fails.
    let mut bad_entra = minimal_catalog_json();
    bad_entra["entries"][0]["service"] = json!("entra-device");
    bad_entra["entries"][0]["platform"] = json!("linux");
    assert!(parse_json(&bad_entra).is_err());

    // Google Workspace device invalid platform fails.
    let mut bad_gws_dev = minimal_catalog_json();
    bad_gws_dev["entries"][0]["service"] = json!("google-workspace-device");
    bad_gws_dev["entries"][0]["platform"] = json!("windows");
    assert!(parse_json(&bad_gws_dev).is_err());

    // Google Workspace Chrome non-numeric version or wrong platform fails.
    let mut bad_chrome = minimal_catalog_json();
    bad_chrome["entries"][0]["service"] = json!("google-workspace-chrome");
    bad_chrome["entries"][0]["vendor"] = json!("google");
    bad_chrome["entries"][0]["platform"] = json!("chrome");
    bad_chrome["entries"][0]["version"] = json!("159.0");
    bad_chrome["entries"][0]["releaseCurrency"] = Value::Null;
    bad_chrome["entries"][0]["sourceUrl"] =
        json!("https://chromiumdash.appspot.com/fetch_milestone_schedule?mstone=160");
    assert!(parse_json(&bad_chrome).is_err());
}

#[test]
fn azure_vm_windows_ltsc_uses_dedicated_channel_and_isolates_iot_and_uncatalogued() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // 1. Windows 11 Enterprise LTSC 2024: Supported (EOS 2029-10-09) and Latest (both running
    //    osName forms and deallocated Azure Marketplace SKUs).
    for (os_name, os_version, offer, sku, expected_id) in [
        (
            "Windows 11 Enterprise LTSC 2024",
            "Microsoft Windows NT 10.0.26100.10248",
            "windows-11",
            "win11-24h2-ent-ltsc",
            "azure-vm-windows-11-enterprise-ltsc-2024-build",
        ),
        (
            "Microsoft Windows 11 Enterprise LTSC",
            "Microsoft Windows NT 10.0.26100.10248",
            "",
            "",
            "azure-vm-windows-11-enterprise-ltsc-2024-build",
        ),
        (
            "",
            "",
            "windows-11",
            "win11-24h2-ent-ltsc",
            "azure-vm-windows-11-enterprise-ltsc-2024",
        ),
        (
            "",
            "",
            "windows-11",
            "win11-24h2-entn-ltsc",
            "azure-vm-windows-11-enterprise-ltsc-2024",
        ),
    ] {
        let eol =
            catalog.evaluate_azure_vm(os_name, os_version, offer, sku, run_date, &empty_dates);
        assert_eq!(
            eol.status,
            SupportStatus::Supported,
            "LTSC 2024 ISM-1501 failed for ({os_name}, {sku})"
        );
        assert!(
            matches!(
                eol.provenance,
                DecisionProvenance::LifecycleCatalog {
                    ref entry_id,
                    end_of_support_date: Some(eos),
                    ..
                } if entry_id == expected_id && eos == date(2029, 10, 9)
            ),
            "unexpected provenance for ({os_name}, {sku}): {:?}",
            eol.provenance
        );
        let curr = catalog.evaluate_azure_vm_currency(os_name, os_version, offer, sku, &empty_curr);
        assert_eq!(curr.status, CurrencyStatus::Current);
        assert!(matches!(
            curr.provenance,
            CurrencyProvenance::LifecycleCatalog {
                release_currency: Some(ReleaseCurrency::Latest),
                ..
            }
        ));
    }

    // 2. Windows 10 Enterprise LTSC 2021: Supported (EOS 2027-01-12) and Previous (N-1 in LTSC).
    for (os_name, os_version, offer, sku, expected_id) in [
        (
            "Windows 10 Enterprise LTSC 2021",
            "Microsoft Windows NT 10.0.19044.7940",
            "windows-10",
            "win10-21h2-ent-ltsc",
            "azure-vm-windows-10-enterprise-ltsc-2021-build",
        ),
        (
            "",
            "",
            "windows-10",
            "win10-21h2-ent-ltsc",
            "azure-vm-windows-10-enterprise-ltsc-2021",
        ),
        (
            "",
            "",
            "windows-10",
            "win10-21h2-ent-ltsc-g2",
            "azure-vm-windows-10-enterprise-ltsc-2021",
        ),
        (
            "",
            "",
            "windows-10",
            "win10-21h2-entn-ltsc-g2",
            "azure-vm-windows-10-enterprise-ltsc-2021",
        ),
    ] {
        let eol =
            catalog.evaluate_azure_vm(os_name, os_version, offer, sku, run_date, &empty_dates);
        assert_eq!(eol.status, SupportStatus::Supported);
        assert!(
            matches!(
                eol.provenance,
                DecisionProvenance::LifecycleCatalog {
                    ref entry_id,
                    end_of_support_date: Some(eos),
                    ..
                } if entry_id == expected_id && eos == date(2027, 1, 12)
            ),
            "unexpected provenance for ({os_name}, {sku}): {:?}",
            eol.provenance
        );
        let curr = catalog.evaluate_azure_vm_currency(os_name, os_version, offer, sku, &empty_curr);
        assert_eq!(curr.status, CurrencyStatus::Current);
        assert!(matches!(
            curr.provenance,
            CurrencyProvenance::LifecycleCatalog {
                release_currency: Some(ReleaseCurrency::Previous),
                ..
            }
        ));
    }

    // 3. Windows 10 Enterprise LTSC 2019: Supported (Extended EOS 2029-01-09) and Older.
    for (os_name, os_version, offer, sku, expected_id) in [
        (
            "Windows 10 Enterprise LTSC 2019",
            "Microsoft Windows NT 10.0.17763.9623",
            "windows-10",
            "rs5-enterprise",
            "azure-vm-windows-10-enterprise-ltsc-2019-build",
        ),
        (
            "Windows 10 Enterprise 2019 LTSC",
            "Microsoft Windows NT 10.0.17763.9623",
            "",
            "",
            "azure-vm-windows-10-enterprise-ltsc-2019-build",
        ),
        (
            "",
            "",
            "windows-10",
            "rs5-enterprise",
            "azure-vm-windows-10-enterprise-ltsc-2019",
        ),
        (
            "",
            "",
            "windows-10",
            "rs5-enterprise-g2",
            "azure-vm-windows-10-enterprise-ltsc-2019",
        ),
        (
            "",
            "",
            "windows-10",
            "rs5-enterprisen-g2",
            "azure-vm-windows-10-enterprise-ltsc-2019",
        ),
    ] {
        let eol =
            catalog.evaluate_azure_vm(os_name, os_version, offer, sku, run_date, &empty_dates);
        assert_eq!(eol.status, SupportStatus::Supported);
        assert!(
            matches!(
                eol.provenance,
                DecisionProvenance::LifecycleCatalog {
                    ref entry_id,
                    end_of_support_date: Some(eos),
                    ..
                } if entry_id == expected_id && eos == date(2029, 1, 9)
            ),
            "unexpected provenance for ({os_name}, {sku}): {:?}",
            eol.provenance
        );
        let curr = catalog.evaluate_azure_vm_currency(os_name, os_version, offer, sku, &empty_curr);
        assert_eq!(curr.status, CurrencyStatus::Outdated);
        assert!(matches!(
            curr.provenance,
            CurrencyProvenance::LifecycleCatalog {
                release_currency: Some(ReleaseCurrency::Older),
                ..
            }
        ));
    }

    // 4. Windows 10 Enterprise 2016 LTSB: Extended EOS 2026-10-13 (Unsupported on 2026-12-08) and Older.
    for (os_name, os_version, offer, sku, expected_id) in [
        (
            "Windows 10 Enterprise 2016 LTSB",
            "Microsoft Windows NT 10.0.14393.8000",
            "",
            "",
            "azure-vm-windows-10-enterprise-ltsb-2016-build",
        ),
        (
            "",
            "",
            "windows-10",
            "win10-1607-ent-ltsb",
            "azure-vm-windows-10-enterprise-ltsb-2016",
        ),
    ] {
        let eol_today =
            catalog.evaluate_azure_vm(os_name, os_version, offer, sku, run_date, &empty_dates);
        assert_eq!(eol_today.status, SupportStatus::Unsupported);
        assert!(matches!(
            eol_today.provenance,
            DecisionProvenance::LifecycleCatalog {
                ref entry_id,
                end_of_support_date: Some(eos),
                ..
            } if entry_id == expected_id && eos == date(2026, 10, 13)
        ));
        assert_eq!(
            catalog
                .evaluate_azure_vm(
                    os_name,
                    os_version,
                    offer,
                    sku,
                    date(2026, 10, 13),
                    &empty_dates,
                )
                .status,
            SupportStatus::Supported
        );
        assert_eq!(
            catalog
                .evaluate_azure_vm_currency(os_name, os_version, offer, sku, &empty_curr)
                .status,
            CurrencyStatus::Outdated
        );
    }

    // 5. IoT Enterprise LTSC and uncatalogued LTSC/LTSB releases never map onto GAC or non-IoT
    //    LTSC entries and stay Unknown (running and deallocated), while operator overrides win.
    for (os_name, os_version, offer, sku) in [
        (
            "Windows 11 IoT Enterprise LTSC 2024",
            "Microsoft Windows NT 10.0.26100.10248",
            "windows-11",
            "win11-24h2-iot-ent-ltsc",
        ),
        ("", "", "windows-11", "win11-24h2-iot-ent-ltsc"),
        (
            "Windows 10 IoT Enterprise LTSC 2021",
            "Microsoft Windows NT 10.0.19044.7940",
            "windows-10",
            "win10-21h2-iot-ent-ltsc",
        ),
        ("", "", "windows-10", "win10-21h2-iot-ent-ltsc"),
        (
            "Windows 10 Enterprise 2015 LTSB",
            "Microsoft Windows NT 10.0.10240.20000",
            "",
            "",
        ),
        (
            "Windows 11 Enterprise LTSC 2027",
            "Microsoft Windows NT 10.0.29000.1",
            "",
            "",
        ),
        ("", "", "windows-11", "win11-27h2-ent-ltsc"),
    ] {
        assert_eq!(
            catalog
                .evaluate_azure_vm(os_name, os_version, offer, sku, run_date, &empty_dates)
                .status,
            SupportStatus::Unknown,
            "IoT/uncatalogued LTSC must stay Unknown for ISM-1501: ({os_name}, {sku})"
        );
        assert_eq!(
            catalog
                .evaluate_azure_vm_currency(os_name, os_version, offer, sku, &empty_curr)
                .status,
            CurrencyStatus::Unknown,
            "IoT/uncatalogued LTSC must stay Unknown for ISM-1407: ({os_name}, {sku})"
        );
    }

    // Operator override on IoT LTSC wins, and GAC overrides do not bleed onto LTSC.
    let mut iot_ovr = BTreeMap::new();
    iot_ovr.insert(
        "windows 11 iot enterprise ltsc:2024".to_owned(),
        date(2034, 10, 10),
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm(
                "Windows 11 IoT Enterprise LTSC 2024",
                "Microsoft Windows NT 10.0.26100.10248",
                "",
                "",
                run_date,
                &iot_ovr,
            )
            .status,
        SupportStatus::Supported
    );
    let mut gac_ovr = BTreeMap::new();
    gac_ovr.insert(
        "windows 11 enterprise:10.0.26100".to_owned(),
        date(2025, 1, 1),
    );
    gac_ovr.insert("windows 10:10.0.19044".to_owned(), date(2025, 1, 1));
    assert_eq!(
        catalog
            .evaluate_azure_vm(
                "Windows 11 Enterprise LTSC 2024",
                "Microsoft Windows NT 10.0.26100.10248",
                "",
                "",
                run_date,
                &gac_ovr,
            )
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm(
                "Windows 10 Enterprise LTSC 2021",
                "Microsoft Windows NT 10.0.19044.7940",
                "",
                "",
                run_date,
                &gac_ovr,
            )
            .status,
        SupportStatus::Supported
    );
}
