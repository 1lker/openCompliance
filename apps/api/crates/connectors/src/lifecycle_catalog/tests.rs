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
fn rejects_wrong_vendor_domain() {
    let mut doc = minimal_catalog_json();
    doc["entries"][0]["vendor"] = json!("redhat");
    doc["entries"][0]["sourceUrl"] = json!("https://ubuntu.com/about/release-cycle");
    let err = parse_json(&doc).expect_err("wrong vendor domain must fail");
    assert!(err.message().contains("outside vendor"));
}

#[test]
fn rejects_end_date_and_reason_mutual_exclusion_violations() {
    let mut both_set = minimal_catalog_json();
    both_set["entries"][0]["endOfSupportDate"] = json!("2029-05-31");
    both_set["entries"][0]["noPublishedEndDateReason"] = json!("Should not also be set.");
    assert!(parse_json(&both_set).is_err());

    let mut neither_set = minimal_catalog_json();
    neither_set["entries"][0]["endOfSupportDate"] = Value::Null;
    neither_set["entries"][0]["noPublishedEndDateReason"] = Value::Null;
    assert!(parse_json(&neither_set).is_err());

    let mut blank_reason = minimal_catalog_json();
    blank_reason["entries"][0]["endOfSupportDate"] = Value::Null;
    blank_reason["entries"][0]["noPublishedEndDateReason"] = json!("   ");
    assert!(parse_json(&blank_reason).is_err());

    let mut em_dash_reason = minimal_catalog_json();
    em_dash_reason["entries"][0]["endOfSupportDate"] = Value::Null;
    em_dash_reason["entries"][0]["noPublishedEndDateReason"] =
        json!("No fixed date \u{2014} rolling stream.");
    assert!(parse_json(&em_dash_reason).is_err());
}

#[test]
fn rejects_future_date_read_invalid_dates_em_dashes_and_duplicates() {
    let mut future_read = minimal_catalog_json();
    future_read["entries"][0]["dateRead"] = json!("2026-12-08");
    let err = parse_json(&future_read).expect_err("dateRead later than catalogVersion must fail");
    assert!(err.message().contains("dateRead"));

    let mut invalid_calendar_eos = minimal_catalog_json();
    invalid_calendar_eos["entries"][0]["endOfSupportDate"] = json!("2026-02-30");
    assert!(parse_json(&invalid_calendar_eos).is_err());

    let mut short_date = minimal_catalog_json();
    short_date["entries"][0]["dateRead"] = json!("2026-2-7");
    assert!(parse_json(&short_date).is_err());

    let mut em_dash_note = minimal_catalog_json();
    em_dash_note["note"] = json!("Catalog \u{2014} note.");
    assert!(parse_json(&em_dash_note).is_err());

    let mut bad_catalog_ver = minimal_catalog_json();
    for bad in [
        "2026-12-07",
        "2026-12-07.0",
        "2026-12-07.01",
        "2026-02-30.1",
    ] {
        bad_catalog_ver["catalogVersion"] = json!(bad);
        assert!(parse_json(&bad_catalog_ver).is_err(), "{bad} must fail");
    }

    let mut wrong_format = minimal_catalog_json();
    wrong_format["formatVersion"] = json!(2);
    assert!(parse_json(&wrong_format).is_err());

    let mut empty_entries = minimal_catalog_json();
    empty_entries["entries"] = json!([]);
    assert!(parse_json(&empty_entries).is_err());

    let mut dup_id = minimal_catalog_json();
    let cloned = dup_id["entries"][0].clone();
    dup_id["entries"].as_array_mut().unwrap().push(cloned);
    assert!(parse_json(&dup_id).is_err());

    let mut dup_key = minimal_catalog_json();
    let mut second = dup_key["entries"][0].clone();
    second["id"] = json!("aws-ssm-ubuntu-24-04-dup");
    second["platform"] = json!("UBUNTU");
    dup_key["entries"].as_array_mut().unwrap().push(second);
    let dup_err = parse_json(&dup_key).expect_err("ambiguous duplicate key must fail");
    assert!(dup_err.message().contains("ambiguous duplicate key"));

    // Two entries sharing one overlapping license token for the same (service, platform, version).
    let mut overlap_lic = minimal_catalog_json();
    overlap_lic["entries"][0]["service"] = json!("google-cloud-vm");
    overlap_lic["entries"][0]["licenses"] = json!(["ubuntu-pro-2404-lts", "shared-lic"]);
    let mut second_lic = overlap_lic["entries"][0].clone();
    second_lic["id"] = json!("gcp-vm-ubuntu-24-04-overlap");
    second_lic["licenses"] = json!(["shared-lic", "other-lic"]);
    overlap_lic["entries"]
        .as_array_mut()
        .unwrap()
        .push(second_lic);
    let lic_err = parse_json(&overlap_lic).expect_err("overlapping license token must fail");
    assert!(lic_err.message().contains("ambiguous duplicate key"));

    // GKE runtime entries must use the `gke:` version prefix.
    let mut bad_gke = minimal_catalog_json();
    bad_gke["entries"][0]["id"] = json!("gcp-gke-1-35-bad");
    bad_gke["entries"][0]["service"] = json!("google-cloud-runtime");
    bad_gke["entries"][0]["vendor"] = json!("google");
    bad_gke["entries"][0]["platform"] = json!("gke");
    bad_gke["entries"][0]["version"] = json!("1.35");
    bad_gke["entries"][0]["releaseCurrency"] = Value::Null;
    bad_gke["entries"][0]["sourceUrl"] =
        json!("https://cloud.google.com/kubernetes-engine/docs/release-schedule");
    let gke_err = parse_json(&bad_gke).expect_err("gke version without gke: prefix must fail");
    assert!(gke_err.message().contains("gke:"));
}

#[test]
fn prefix_version_match_requires_dot_or_hyphen_boundary() {
    let doc = json!({
        "formatVersion": 1,
        "catalogVersion": "2026-12-07.1",
        "note": "Synthetic catalog verifying prefix boundary matching.",
        "entries": [
            {
                "id": "demo-os-1",
                "service": "aws-ssm",
                "vendor": "canonical",
                "platform": "Demo OS",
                "platformAliases": [],
                "version": "1",
                "versionMatch": "prefix",
                "imageFamily": null,
                "licenses": [],
                "endOfSupportDate": "2025-01-01",
                "noPublishedEndDateReason": null,
                "releaseCurrency": "older",
                "noReleaseCurrencyReason": null,
                "sourceUrl": "https://ubuntu.com/about/release-cycle",
                "dateRead": "2026-12-07"
            },
            {
                "id": "demo-os-2",
                "service": "aws-ssm",
                "vendor": "canonical",
                "platform": "Demo OS",
                "platformAliases": [],
                "version": "2",
                "versionMatch": "prefix",
                "imageFamily": null,
                "licenses": [],
                "endOfSupportDate": "2030-01-01",
                "noPublishedEndDateReason": null,
                "releaseCurrency": "latest",
                "noReleaseCurrencyReason": null,
                "sourceUrl": "https://ubuntu.com/about/release-cycle",
                "dateRead": "2026-12-07"
            }
        ]
    });
    let catalog = parse_json(&doc).expect("synthetic prefix catalog parses");
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 7);

    for matching in ["1", "1.0", "1.2.3", "1-sp1"] {
        assert_eq!(
            catalog
                .evaluate_aws_ssm("Demo OS", matching, run_date, &empty)
                .status,
            SupportStatus::Unsupported,
            "{matching} must match prefix 1"
        );
    }
    for non_matching in ["10", "10.0", "11", "1a"] {
        assert_eq!(
            catalog
                .evaluate_aws_ssm("Demo OS", non_matching, run_date, &empty)
                .status,
            SupportStatus::Unknown,
            "{non_matching} must NOT match prefix 1"
        );
    }
    for matching in ["2", "2.0", "2-lts"] {
        assert_eq!(
            catalog
                .evaluate_aws_ssm("Demo OS", matching, run_date, &empty)
                .status,
            SupportStatus::Supported,
            "{matching} must match prefix 2"
        );
    }
    for non_matching in ["20", "20.04", "2023", "2b"] {
        assert_eq!(
            catalog
                .evaluate_aws_ssm("Demo OS", non_matching, run_date, &empty)
                .status,
            SupportStatus::Unknown,
            "{non_matching} must NOT match prefix 2"
        );
    }

    // Also confirm non-collision on the shipped catalog.
    let shipped_cat = shipped();
    assert_eq!(
        shipped_cat
            .evaluate_aws_ssm("Amazon Linux", "20", run_date, &empty)
            .status,
        SupportStatus::Unknown
    );
    assert_eq!(
        shipped_cat
            .evaluate_aws_ssm("Bottlerocket OS", "10.0", run_date, &empty)
            .status,
        SupportStatus::Unknown
    );
}

#[test]
fn evaluate_aws_ssm_catalog_boundaries_overrides_no_date_and_unknown() {
    let catalog = shipped();
    let empty = BTreeMap::new();

    // Prefix match + whitespace/case normalization + inclusive EOS boundary.
    let before = catalog.evaluate_aws_ssm(
        "  AMAZON   Linux ",
        "2023.5.20240701",
        date(2029, 6, 29),
        &empty,
    );
    assert_eq!(before.status, SupportStatus::Supported);
    assert!(matches!(
        before.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "aws-ssm-amazon-linux-2023"
    ));

    let on_eos = catalog.evaluate_aws_ssm("Amazon Linux", "2023", date(2029, 6, 30), &empty);
    assert_eq!(on_eos.status, SupportStatus::Supported);

    let past_eos = catalog.evaluate_aws_ssm("Amazon Linux", "2023", date(2029, 7, 1), &empty);
    assert_eq!(past_eos.status, SupportStatus::Unsupported);
    assert!(
        past_eos
            .provenance_summary()
            .contains("lifecycle catalog v2026-12-08.1")
    );
    assert!(
        past_eos
            .provenance_summary()
            .contains("aws-ssm-amazon-linux-2023")
    );

    // Windows Server Standard & Datacenter SSM PlatformName + build version matching.
    let win2022 = catalog.evaluate_aws_ssm(
        "Microsoft Windows Server 2022 Standard",
        "10.0.20348",
        date(2026, 12, 7),
        &empty,
    );
    assert_eq!(win2022.status, SupportStatus::Supported);

    let win2012r2 = catalog.evaluate_aws_ssm(
        "Microsoft Windows Server 2012 R2 Standard",
        "6.3.9600",
        date(2026, 12, 7),
        &empty,
    );
    assert_eq!(win2012r2.status, SupportStatus::Unsupported);

    // Prefix override vs exact override precedence.
    let mut overrides = BTreeMap::new();
    overrides.insert("red hat enterprise linux:8".to_owned(), date(2031, 5, 31));
    let prefix_override = catalog.evaluate_aws_ssm(
        "Red Hat Enterprise Linux",
        "8.10",
        date(2030, 1, 1),
        &overrides,
    );
    assert_eq!(prefix_override.status, SupportStatus::Supported);
    assert_eq!(
        prefix_override.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "red hat enterprise linux:8".to_owned(),
            end_of_support_date: date(2031, 5, 31),
        }
    );
    assert!(
        prefix_override
            .provenance_summary()
            .contains("workspace override (support_date_overrides")
    );

    overrides.insert("red hat enterprise linux:8.10".to_owned(), date(2026, 1, 1));
    let exact_override = catalog.evaluate_aws_ssm(
        "Red Hat Enterprise Linux",
        "8.10",
        date(2026, 12, 7),
        &overrides,
    );
    assert_eq!(exact_override.status, SupportStatus::Unsupported);
    assert_eq!(
        exact_override.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "red hat enterprise linux:8.10".to_owned(),
            end_of_support_date: date(2026, 1, 1),
        }
    );

    // No published end date (macOS & Bottlerocket) never passes.
    let macos = catalog.evaluate_aws_ssm("macOS", "15.2", date(2026, 12, 7), &empty);
    assert_eq!(macos.status, SupportStatus::NoPublishedEndDate);
    assert!(macos.provenance_summary().contains("no published end date"));

    let bottlerocket =
        catalog.evaluate_aws_ssm("Bottlerocket OS", "1.25.0", date(2026, 12, 7), &empty);
    assert_eq!(bottlerocket.status, SupportStatus::NoPublishedEndDate);

    // Unknown OS never passes.
    let unknown = catalog.evaluate_aws_ssm("Haiku", "1.0", date(2026, 12, 7), &empty);
    assert_eq!(unknown.status, SupportStatus::Unknown);
    assert_eq!(
        unknown.provenance,
        DecisionProvenance::Unmapped {
            catalog_version: "2026-12-08.1".to_owned(),
        }
    );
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
fn gws_chrome_160_uses_extended_stable_m164_boundary() {
    let catalog = shipped();
    let empty = BTreeMap::new();

    let supported = catalog.evaluate_gws_chrome(160, date(2027, 3, 2), &empty);
    assert_eq!(supported.status, SupportStatus::Supported);
    assert!(matches!(
        supported.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            ref source_url,
            ..
        } if entry_id == "gws-chrome-160" && source_url.ends_with("mstone=164")
    ));
    assert_eq!(
        catalog
            .evaluate_gws_chrome(160, date(2027, 3, 3), &empty)
            .status,
        SupportStatus::Unsupported
    );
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

#[test]
fn gcp_vm_boot_disk_license_gate_covers_non_ubuntu_aliases_and_rejects_unknown() {
    let catalog = shipped();
    let run_date = date(2026, 12, 8);

    // 1. oracle-linux-* gates both platform (including aliases ol/oracle/oracle-linux) and major.
    let ol8_uri = "https://www.googleapis.com/compute/v1/projects/oracle-linux-cloud/global/licenses/oracle-linux-8";
    let ol8_lic = vec![ol8_uri.to_owned()];
    let mut ol8_older = BTreeMap::new();
    ol8_older.insert("oracle-linux-8".to_owned(), ReleaseCurrency::Older);
    let ol9_upgraded = catalog.evaluate_gcp_vm_currency("ol", "9.4", &ol8_lic, &ol8_older);
    assert_eq!(ol9_upgraded.status, CurrencyStatus::Current);
    assert!(ol9_upgraded.matched_license.is_none());

    let mut ol8_dates = BTreeMap::new();
    ol8_dates.insert("oracle-linux-8".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm("custom-os", "1.0", &ol8_lic, run_date, &ol8_dates)
            .status,
        SupportStatus::Unknown
    );
    for alias in ["ol", "oracle", "oracle-linux"] {
        let matched = catalog.evaluate_gcp_vm(alias, "8.10", &ol8_lic, run_date, &ol8_dates);
        assert_eq!(matched.status, SupportStatus::Supported, "alias={alias}");
        assert_eq!(
            matched.matched_license.as_deref(),
            Some("oracle-linux-8"),
            "alias={alias}"
        );
    }

    // 2. cos / cos-<milestone> gate platform and milestone when present.
    let cos_uri = "https://www.googleapis.com/compute/v1/projects/cos-cloud/global/licenses/cos";
    let cos_lic = vec![cos_uri.to_owned()];
    let mut cos_dates = BTreeMap::new();
    cos_dates.insert("cos".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm("ubuntu", "24.04", &cos_lic, run_date, &cos_dates)
            .matched_license,
        None
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm("custom-os", "1.0", &cos_lic, run_date, &cos_dates)
            .status,
        SupportStatus::Unknown
    );
    let cos_ok = catalog.evaluate_gcp_vm("cos", "125", &cos_lic, run_date, &cos_dates);
    assert_eq!(cos_ok.matched_license.as_deref(), Some("cos"));

    let cos_117_lic = vec!["cos-117-lts".to_owned()];
    let mut cos_117_dates = BTreeMap::new();
    cos_117_dates.insert("cos-117-lts".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm("cos", "125", &cos_117_lic, run_date, &cos_117_dates)
            .matched_license,
        None
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm("cos", "117", &cos_117_lic, run_date, &cos_117_dates)
            .matched_license
            .as_deref(),
        Some("cos-117-lts")
    );

    // 3. Major-only opensuse-leap-15 and unversioned opensuse-leap gate platform (incl. alias
    //    "opensuse") and major version.
    let leap_15_lic = vec!["opensuse-leap-15".to_owned()];
    let mut leap_15_dates = BTreeMap::new();
    leap_15_dates.insert("opensuse-leap-15".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm(
                "opensuse-leap",
                "16.0",
                &leap_15_lic,
                run_date,
                &leap_15_dates
            )
            .matched_license,
        None
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm("opensuse", "15.6", &leap_15_lic, run_date, &leap_15_dates)
            .matched_license
            .as_deref(),
        Some("opensuse-leap-15")
    );

    // 4. Catalog platformAliases ("redhat", "rocky-linux", "opensuse") match their licenses.
    for (short, ver, lic) in [
        ("redhat", "8.9", "rhel-8-byos"),
        ("rocky-linux", "9.4", "rocky-linux-9"),
        ("opensuse", "15.6", "opensuse-leap-15-6"),
    ] {
        let lics = vec![lic.to_owned()];
        let mut ovr = BTreeMap::new();
        ovr.insert(lic.to_owned(), date(2035, 1, 1));
        let dec = catalog.evaluate_gcp_vm(short, ver, &lics, run_date, &ovr);
        assert_eq!(
            dec.matched_license.as_deref(),
            Some(lic),
            "alias {short}/{ver} must match license {lic}"
        );
    }

    // 5. Unrecognised boot-disk licenses never fall through to "matches".
    let unknown_uri = "https://www.googleapis.com/compute/v1/projects/vendor-cloud/global/licenses/custom-vendor-lic";
    let unknown_lic = vec![unknown_uri.to_owned()];
    let mut unknown_dates = BTreeMap::new();
    unknown_dates.insert("custom-vendor-lic".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm("custom-os", "1.0", &unknown_lic, run_date, &unknown_dates)
            .status,
        SupportStatus::Unknown
    );
    let mut unknown_curr = BTreeMap::new();
    unknown_curr.insert("custom-vendor-lic".to_owned(), ReleaseCurrency::Latest);
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("custom-os", "1.0", &unknown_lic, &unknown_curr)
            .status,
        CurrencyStatus::Unknown
    );
}
