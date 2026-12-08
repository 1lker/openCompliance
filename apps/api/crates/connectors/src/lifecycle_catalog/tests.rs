use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDate;
use serde_json::{Value, json};

use super::{
    CurrencyProvenance, CurrencyStatus, DecisionProvenance, FORMAT_VERSION, LifecycleService,
    ReleaseCurrency, SHIPPED, SupportStatus, VENDOR_DOMAINS, allowed_domains_for_vendor, parse,
    parse_https_host, require_valid, shipped, status_for_currency, status_for_date,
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
fn shipped_catalog_passes_require_valid() {
    require_valid().expect("shipped lifecycle catalog must be valid");
    let catalog = shipped();
    assert_eq!(catalog.format_version, FORMAT_VERSION);
    assert_eq!(catalog.catalog_version, "2026-12-08.1");
    assert!(!catalog.note.contains('\u{2014}'));
    for service in [
        LifecycleService::AwsSsm,
        LifecycleService::GoogleCloudVm,
        LifecycleService::GoogleCloudRuntime,
        LifecycleService::AzureVm,
        LifecycleService::AzureRuntime,
        LifecycleService::EntraDevice,
        LifecycleService::GoogleWorkspaceDevice,
        LifecycleService::GoogleWorkspaceChrome,
    ] {
        assert!(
            catalog.entries.iter().any(|e| e.service == service),
            "shipped catalog must contain entries for {service:?}"
        );
    }
    let al2023 = catalog
        .entry("aws-ssm-amazon-linux-2023")
        .expect("AL2023 entry present");
    assert_eq!(al2023.end_of_support_date, Some(date(2029, 6, 30)));
    assert_eq!(al2023.release_currency, Some(ReleaseCurrency::Latest));
}

#[test]
fn every_vendor_domain_is_used_and_every_source_url_is_on_vendors_own_site() {
    let catalog = parse(SHIPPED).expect("shipped catalog parses");
    let mut used_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();

    for entry in &catalog.entries {
        let host = parse_https_host(&entry.source_url)
            .unwrap_or_else(|err| panic!("{}: invalid sourceUrl: {err}", entry.id));
        let domains = allowed_domains_for_vendor(&entry.vendor)
            .unwrap_or_else(|| panic!("{}: unknown vendor {}", entry.id, entry.vendor));
        let matched = domains.iter().copied().find(|domain| {
            host == *domain
                || (host.len() > domain.len()
                    && host.ends_with(domain)
                    && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
        });
        let Some(domain) = matched else {
            panic!(
                "{}: sourceUrl {} (host {host}) is outside vendor {}'s domains {domains:?}",
                entry.id, entry.source_url, entry.vendor
            );
        };
        let vendor_slug = VENDOR_DOMAINS
            .iter()
            .find(|&&(slug, _)| slug == entry.vendor)
            .expect("vendor slug present")
            .0;
        used_pairs.insert((vendor_slug, domain));
    }

    for &(vendor, domains) in VENDOR_DOMAINS {
        assert!(!domains.is_empty(), "vendor {vendor} has empty domain list");
        for &domain in domains {
            assert!(
                used_pairs.contains(&(vendor, domain)),
                "VENDOR_DOMAINS entry ({vendor}, {domain}) is unused by shipped catalog; remove it"
            );
        }
    }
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
fn status_for_date_is_inclusive_on_end_of_support_day() {
    let eos = date(2027, 5, 31);
    assert_eq!(
        status_for_date(eos, date(2027, 5, 30)),
        SupportStatus::Supported
    );
    assert_eq!(
        status_for_date(eos, date(2027, 5, 31)),
        SupportStatus::Supported
    );
    assert_eq!(
        status_for_date(eos, date(2027, 6, 1)),
        SupportStatus::Unsupported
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
fn evaluate_gcp_vm_ubuntu_pro_license_precedence_and_inplace_upgrade_safety() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let pro_2204_url =
        "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts"
            .to_owned();

    // Standard Ubuntu 22.04 ends 2027-05-31.
    let std_2204_on = catalog.evaluate_gcp_vm("ubuntu", "22.04", &[], date(2027, 5, 31), &empty);
    assert_eq!(std_2204_on.status, SupportStatus::Supported);
    let std_2204_after = catalog.evaluate_gcp_vm("ubuntu", "22.04", &[], date(2027, 6, 1), &empty);
    assert_eq!(std_2204_after.status, SupportStatus::Unsupported);
    assert!(std_2204_after.matched_license.is_none());

    // Ubuntu Pro 22.04 boot-disk license + matching osInfo selects Pro (EOS 2032-05-31).
    let pro_2204 = catalog.evaluate_gcp_vm(
        "ubuntu",
        "22.04",
        std::slice::from_ref(&pro_2204_url),
        date(2028, 1, 1),
        &empty,
    );
    assert_eq!(pro_2204.status, SupportStatus::Supported);
    assert_eq!(
        pro_2204.matched_license.as_deref(),
        Some("ubuntu-pro-2204-lts")
    );
    assert!(matches!(
        pro_2204.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "gcp-vm-ubuntu-pro-22-04"
    ));
    assert!(
        pro_2204
            .provenance_summary()
            .contains("[license: ubuntu-pro-2204-lts]")
    );

    // Mixed-case `/Licenses/` path segment normalizes cleanly to the Pro license token.
    let mixed_case_url =
        "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/Licenses/Ubuntu-Pro-2204-LTS"
            .to_owned();
    let pro_mixed = catalog.evaluate_gcp_vm(
        "ubuntu",
        "22.04",
        &[mixed_case_url],
        date(2028, 1, 1),
        &empty,
    );
    assert_eq!(pro_mixed.status, SupportStatus::Supported);
    assert_eq!(
        pro_mixed.matched_license.as_deref(),
        Some("ubuntu-pro-2204-lts")
    );

    let pro_2204_expired = catalog.evaluate_gcp_vm(
        "ubuntu",
        "22.04",
        std::slice::from_ref(&pro_2204_url),
        date(2032, 6, 1),
        &empty,
    );
    assert_eq!(pro_2204_expired.status, SupportStatus::Unsupported);

    // In-place upgrade to 24.04 with stale 22.04 Pro disk license must NOT inherit 22.04 Pro.
    let upgraded_2404 = catalog.evaluate_gcp_vm(
        "ubuntu",
        "24.04",
        std::slice::from_ref(&pro_2204_url),
        date(2030, 1, 1),
        &empty,
    );
    assert_eq!(upgraded_2404.status, SupportStatus::Unsupported);
    assert!(upgraded_2404.matched_license.is_none());
    assert!(matches!(
        upgraded_2404.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "gcp-vm-ubuntu-24-04"
    ));

    // In-place upgrade to unmapped 28.04 with stale 22.04 Pro license must stay Unknown.
    let upgraded_unknown = catalog.evaluate_gcp_vm(
        "ubuntu",
        "28.04",
        std::slice::from_ref(&pro_2204_url),
        date(2026, 12, 7),
        &empty,
    );
    assert_eq!(upgraded_unknown.status, SupportStatus::Unknown);

    // Windows Server year token & build prefix on GCP VM.
    assert_eq!(
        catalog
            .evaluate_gcp_vm("windows", "2022", &[], date(2026, 12, 7), &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm("windows", "10.0.20348.2849", &[], date(2026, 12, 7), &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm("windows", "2012-r2", &[], date(2026, 12, 7), &empty)
            .status,
        SupportStatus::Unsupported
    );

    // Fedora CoreOS evaluates as NoPublishedEndDate across both shortName forms.
    assert_eq!(
        catalog
            .evaluate_gcp_vm("fedora-coreos", "stable", &[], date(2026, 12, 7), &empty)
            .status,
        SupportStatus::NoPublishedEndDate
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm(
                "fedora",
                "43.20261115.3.0",
                &["fedora-coreos-stable".to_owned()],
                date(2026, 12, 7),
                &empty,
            )
            .status,
        SupportStatus::NoPublishedEndDate
    );

    // License override beats osInfo override.
    let mut overrides = BTreeMap::new();
    overrides.insert("ubuntu:22.04".to_owned(), date(2025, 1, 1));
    overrides.insert("ubuntu-pro-2204-lts".to_owned(), date(2035, 5, 31));
    let lic_override = catalog.evaluate_gcp_vm(
        "ubuntu",
        "22.04",
        &[pro_2204_url],
        date(2033, 1, 1),
        &overrides,
    );
    assert_eq!(lic_override.status, SupportStatus::Supported);
    assert_eq!(
        lic_override.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "ubuntu-pro-2204-lts".to_owned(),
            end_of_support_date: date(2035, 5, 31),
        }
    );
}

#[test]
fn evaluate_gcp_runtime_service_disambiguation_gke_and_overrides() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 7);

    // Same runtime ID (`go124`) has different EOS dates on Cloud Functions vs App Engine.
    let cf_go124 = catalog.evaluate_gcp_runtime("cloud-functions", "go124", run_date, &empty);
    assert_eq!(cf_go124.status, SupportStatus::Unsupported);
    assert!(matches!(
        cf_go124.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. } if entry_id == "gcp-cf-go124"
    ));

    let gae_go124 = catalog.evaluate_gcp_runtime("app-engine", "go124", run_date, &empty);
    assert_eq!(gae_go124.status, SupportStatus::Supported);
    assert!(matches!(
        gae_go124.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. } if entry_id == "gcp-gae-go124"
    ));

    // Service-qualified override takes precedence over unqualified and stays scoped to service.
    let mut overrides = BTreeMap::new();
    overrides.insert("cloud-functions:python310".to_owned(), date(2028, 1, 1));
    let cf_py310 =
        catalog.evaluate_gcp_runtime("cloud-functions", "python310", run_date, &overrides);
    assert_eq!(cf_py310.status, SupportStatus::Supported);
    assert_eq!(
        cf_py310.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "cloud-functions:python310".to_owned(),
            end_of_support_date: date(2028, 1, 1),
        }
    );
    let gae_py310 = catalog.evaluate_gcp_runtime("app-engine", "python310", run_date, &overrides);
    assert_eq!(gae_py310.status, SupportStatus::Unsupported);

    overrides.insert("python310".to_owned(), date(2025, 1, 1));
    let cf_still_qualified =
        catalog.evaluate_gcp_runtime("cloud-functions", "python310", run_date, &overrides);
    assert_eq!(cf_still_qualified.status, SupportStatus::Supported);
    let gae_unqualified =
        catalog.evaluate_gcp_runtime("app-engine", "python310", run_date, &overrides);
    assert_eq!(
        gae_unqualified.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "python310".to_owned(),
            end_of_support_date: date(2025, 1, 1),
        }
    );

    // App Engine Flexible custom & unversioned runtimes evaluate as NoPublishedEndDate.
    for runtime in ["custom", "python", "nodejs", "aspnetcore", "dotnet"] {
        let dec = catalog.evaluate_gcp_runtime("app-engine", runtime, run_date, &empty);
        assert_eq!(
            dec.status,
            SupportStatus::NoPublishedEndDate,
            "App Engine flexible {runtime} must never pass"
        );
    }

    // Cloud Functions go126 (two-month estimate) evaluates as NoPublishedEndDate.
    let cf_go126 = catalog.evaluate_gcp_runtime("cloud-functions", "go126", run_date, &empty);
    assert_eq!(cf_go126.status, SupportStatus::NoPublishedEndDate);

    // GKE full patch version, bare minor, and gke:<minor> forms all resolve cleanly.
    let gke_135 = catalog.evaluate_gcp_runtime("gke", "1.35.2-gke.1100", run_date, &empty);
    assert_eq!(gke_135.status, SupportStatus::Supported);
    assert!(matches!(
        gke_135.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. } if entry_id == "gcp-gke-1-35"
    ));

    let gke_133 = catalog.evaluate_gcp_runtime("gke", "1.33.2-gke.1100", run_date, &empty);
    assert_eq!(gke_133.status, SupportStatus::Unsupported);

    let mut gke_overrides = BTreeMap::new();
    gke_overrides.insert("gke:1.33".to_owned(), date(2027, 6, 12));
    let gke_133_ext =
        catalog.evaluate_gcp_runtime("gke", "1.33.2-gke.1100", run_date, &gke_overrides);
    assert_eq!(gke_133_ext.status, SupportStatus::Supported);
    assert_eq!(
        gke_133_ext.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "gke:1.33".to_owned(),
            end_of_support_date: date(2027, 6, 12),
        }
    );

    // Whitespace after `gke:` prefix is trimmed so catalog and override lookups match.
    let gke_ws = catalog.evaluate_gcp_runtime("gke", "gke: 1.35.2-gke.1100", run_date, &empty);
    assert_eq!(gke_ws.status, SupportStatus::Supported);
    assert!(matches!(
        gke_ws.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. } if entry_id == "gcp-gke-1-35"
    ));

    let gke_minor_ws = catalog.evaluate_gcp_runtime("gke", "gke: 1.35", run_date, &empty);
    assert_eq!(gke_minor_ws.status, SupportStatus::Supported);

    gke_overrides.insert("gke:1.35".to_owned(), date(2025, 1, 1));
    let gke_ws_ovr =
        catalog.evaluate_gcp_runtime("gke", "gke: 1.35.2-gke.1100", run_date, &gke_overrides);
    assert_eq!(gke_ws_ovr.status, SupportStatus::Unsupported);
    assert_eq!(
        gke_ws_ovr.provenance,
        DecisionProvenance::WorkspaceOverride {
            key: "gke:1.35".to_owned(),
            end_of_support_date: date(2025, 1, 1),
        }
    );

    let gke_blank = catalog.evaluate_gcp_runtime("gke", "gke:   ", run_date, &empty);
    assert_eq!(gke_blank.status, SupportStatus::Unknown);
}

#[test]
fn evaluate_gcp_vm_blank_version_never_matches_dated_licensed_entry() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let pro_2204_url =
        "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts"
            .to_owned();
    let run_date = date(2028, 1, 1);

    for blank_version in ["", "   "] {
        let decision = catalog.evaluate_gcp_vm(
            "ubuntu",
            blank_version,
            std::slice::from_ref(&pro_2204_url),
            run_date,
            &empty,
        );
        assert_eq!(
            decision.status,
            SupportStatus::Unknown,
            "blank version {blank_version:?} must never match Ubuntu Pro 22.04"
        );
        assert!(decision.matched_license.is_none());
    }

    // Even a workspace license override must not let a missing osInfo.version pass.
    let mut overrides = BTreeMap::new();
    overrides.insert("ubuntu-pro-2204-lts".to_owned(), date(2035, 5, 31));
    let blank_with_override = catalog.evaluate_gcp_vm(
        "ubuntu",
        "",
        std::slice::from_ref(&pro_2204_url),
        run_date,
        &overrides,
    );
    assert_eq!(blank_with_override.status, SupportStatus::Unknown);

    // Matching version + Ubuntu Pro license still resolves to Supported.
    let valid_pro = catalog.evaluate_gcp_vm(
        "ubuntu",
        "22.04",
        std::slice::from_ref(&pro_2204_url),
        run_date,
        &empty,
    );
    assert_eq!(valid_pro.status, SupportStatus::Supported);

    // Rolling no-end-date stream (Fedora CoreOS) stays NoPublishedEndDate.
    let fedora_coreos = catalog.evaluate_gcp_vm(
        "fedora",
        "43.20261115.3.0",
        &["fedora-coreos-stable".to_owned()],
        date(2026, 12, 7),
        &empty,
    );
    assert_eq!(fedora_coreos.status, SupportStatus::NoPublishedEndDate);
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
fn evaluate_azure_vm_instance_view_image_fallback_ubuntu_pro_and_overrides() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // Running VMs via instanceView osName + osVersion.
    let win2022 = catalog.evaluate_azure_vm(
        "Windows Server 2022 Datacenter",
        "10.0.20348.2849",
        "",
        "",
        run_date,
        &empty,
    );
    assert_eq!(win2022.status, SupportStatus::Supported);

    let win2012r2 = catalog.evaluate_azure_vm(
        "Windows Server 2012 R2 Datacenter",
        "6.3.9600",
        "",
        "",
        run_date,
        &empty,
    );
    assert_eq!(win2012r2.status, SupportStatus::Unsupported);

    // Running Ubuntu 20.04 Standard is EOL on 2026-12-08, while Ubuntu Pro 20.04 is supported
    // through 2030-05-31.
    let ubuntu_std = catalog.evaluate_azure_vm(
        "ubuntu",
        "20.04",
        "0001-com-ubuntu-server-focal",
        "20_04-lts-gen2",
        run_date,
        &empty,
    );
    assert_eq!(ubuntu_std.status, SupportStatus::Unsupported);
    assert!(ubuntu_std.matched_license.is_none());

    let ubuntu_pro = catalog.evaluate_azure_vm(
        "ubuntu",
        "20.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        run_date,
        &empty,
    );
    assert_eq!(ubuntu_pro.status, SupportStatus::Supported);
    assert_eq!(
        ubuntu_pro.matched_license.as_deref(),
        Some("ubuntu-pro-2004-lts")
    );

    // Stale 20.04 Pro Marketplace image after an in-place upgrade to 24.04 does NOT inherit 20.04 Pro.
    let upgraded_2404 = catalog.evaluate_azure_vm(
        "ubuntu",
        "24.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        date(2030, 1, 1),
        &empty,
    );
    assert_eq!(upgraded_2404.status, SupportStatus::Unsupported);
    assert!(upgraded_2404.matched_license.is_none());

    // Deallocated VMs fall back to imageReference offer + sku.
    let dealloc_win = catalog.evaluate_azure_vm(
        "",
        "",
        "WindowsServer",
        "2025-datacenter-azure-edition",
        run_date,
        &empty,
    );
    assert_eq!(dealloc_win.status, SupportStatus::Supported);

    let dealloc_sles_sp6 =
        catalog.evaluate_azure_vm("", "", "sles-15-sp6-basic", "gen2", run_date, &empty);
    assert_eq!(dealloc_sles_sp6.status, SupportStatus::Unsupported);

    let dealloc_sles_sp7 =
        catalog.evaluate_azure_vm("", "", "sles-15-sp7-basic", "gen2", run_date, &empty);
    assert_eq!(dealloc_sles_sp7.status, SupportStatus::Supported);

    let dealloc_pro_codename = catalog.evaluate_azure_vm(
        "",
        "",
        "0001-com-ubuntu-pro-jammy",
        "pro-gen2",
        date(2028, 1, 1),
        &empty,
    );
    assert_eq!(dealloc_pro_codename.status, SupportStatus::Supported);
    assert_eq!(
        dealloc_pro_codename.matched_license.as_deref(),
        Some("ubuntu-pro-2204-lts")
    );

    // Rolling / no fixed end date (Azure Linux 3.0 & Flatcar).
    assert_eq!(
        catalog
            .evaluate_azure_vm("Azure Linux", "3.0", "", "", run_date, &empty)
            .status,
        SupportStatus::NoPublishedEndDate
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm(
                "",
                "",
                "flatcar-container-linux",
                "stable",
                run_date,
                &empty
            )
            .status,
        SupportStatus::NoPublishedEndDate
    );

    // Custom VM image without catalog match stays Unknown unless overridden.
    let custom = catalog.evaluate_azure_vm("", "", "custom-corp-os", "v1", run_date, &empty);
    assert_eq!(custom.status, SupportStatus::Unknown);

    let mut overrides = BTreeMap::new();
    overrides.insert("custom-corp-os:v1".to_owned(), date(2029, 1, 1));
    let overridden =
        catalog.evaluate_azure_vm("", "", "custom-corp-os", "v1", run_date, &overrides);
    assert_eq!(overridden.status, SupportStatus::Supported);
    assert!(matches!(
        overridden.provenance,
        DecisionProvenance::WorkspaceOverride { .. }
    ));
}

#[test]
fn evaluate_azure_runtime_app_service_aks_containers_and_overrides() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // AKS versions: 1.35 supported (2027-03-31), 1.34 EOL (2026-11-30), 1.38 TBD NoPublishedEndDate.
    assert_eq!(
        catalog
            .evaluate_azure_runtime("aks", "1.35.2", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("aks", "aks:1.34.1", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("aks", "1.38.0", run_date, &empty)
            .status,
        SupportStatus::NoPublishedEndDate
    );

    // AKS LTS workspace override.
    let mut aks_ovr = BTreeMap::new();
    aks_ovr.insert("aks:1.34".to_owned(), date(2027, 11, 30));
    assert_eq!(
        catalog
            .evaluate_azure_runtime("aks", "1.34.1", run_date, &aks_ovr)
            .status,
        SupportStatus::Supported
    );

    // App Service Linux & Windows runtimes.
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "DOTNETCORE|10.0", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "DOTNET|10.0", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "DOTNETCORE|8.0", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "dotnet:v4.8", run_date, &empty)
            .status,
        SupportStatus::NoPublishedEndDate
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "NODE|22-lts", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "node:~20", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "PYTHON|3.12", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "python:3.10", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "TOMCAT|8.5-java11", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "TOMCAT|10.1-java21", run_date, &empty)
            .status,
        SupportStatus::NoPublishedEndDate
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "JBOSSEAP|7-java11", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime("app-service", "JBOSSEAP|8-java21", run_date, &empty)
            .status,
        SupportStatus::Supported
    );

    // Custom container images stay Unknown unless explicitly overridden.
    assert_eq!(
        catalog
            .evaluate_azure_runtime(
                "app-service",
                "DOCKER|myregistry.azurecr.io/app:1",
                run_date,
                &empty
            )
            .status,
        SupportStatus::Unknown
    );
    let mut docker_ovr = BTreeMap::new();
    docker_ovr.insert(
        "docker|myregistry.azurecr.io/app:1".to_owned(),
        date(2028, 1, 1),
    );
    assert_eq!(
        catalog
            .evaluate_azure_runtime(
                "app-service",
                "DOCKER|myregistry.azurecr.io/app:1",
                run_date,
                &docker_ovr
            )
            .status,
        SupportStatus::Supported
    );
}

#[test]
fn evaluate_entra_device_windows_apple_android_linux_and_overrides() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // Windows 11 26H2 & 25H2 supported; 24H2 Home/Pro EOL (2026-10-13); Windows 10 22H2 EOL.
    assert_eq!(
        catalog
            .evaluate_entra_device("windows", "10.0.26300.1234", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_entra_device("windows", "10.0.26200.555", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_entra_device("windows", "10.0.26100.4000", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_entra_device("windows", "10.0.19045.5131", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );

    // Enterprise/Education override for Windows 11 24H2 (2027-10-12).
    let mut ent_ovr = BTreeMap::new();
    ent_ovr.insert("windows:10.0.26100".to_owned(), date(2027, 10, 12));
    assert_eq!(
        catalog
            .evaluate_entra_device("windows", "10.0.26100.4000", run_date, &ent_ovr)
            .status,
        SupportStatus::Supported
    );

    // Windows Server 2019 supported (2029-01-09); 2012 R2 EOL.
    assert_eq!(
        catalog
            .evaluate_entra_device("windows-server", "10.0.17763.6532", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_entra_device("windows-server", "6.3.9600", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );

    // Apple & Android publish no fixed EOS dates.
    for (plat, ver) in [
        ("macos", "27.1"),
        ("ios", "26.2"),
        ("ipados", "27.0"),
        ("android", "17.0"),
    ] {
        assert_eq!(
            catalog
                .evaluate_entra_device(plat, ver, run_date, &empty)
                .status,
            SupportStatus::NoPublishedEndDate,
            "{plat}:{ver} must be NoPublishedEndDate"
        );
    }

    // Generic Entra Linux is never mapped to kernel.org dates (stays Unknown).
    assert_eq!(
        catalog
            .evaluate_entra_device("linux", "6.8.0", run_date, &empty)
            .status,
        SupportStatus::Unknown
    );
}

#[test]
fn evaluate_gws_device_and_chrome_catalog_and_overrides() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // ChromeOS M158 (current even-milestone Stable through M160 on 2027-01-06), M159 (active odd
    // Beta-only through latest_beta 2026-12-10), and M150 (LTS through 2027-03-23) are supported;
    // M157 (expired Beta) and M144 (past LTS) are unsupported.
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "158.0.8127.123", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "159.0.8154.54", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "159.0.8154.54", date(2026, 12, 11), &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "150.0", run_date, &empty)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "157.0", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "144.0", run_date, &empty)
            .status,
        SupportStatus::Unsupported
    );

    // Android/iOS/iPadOS have no published EOS dates.
    for (plat, ver) in [("android", "17"), ("ios", "27.1"), ("ipados", "26.4")] {
        assert_eq!(
            catalog
                .evaluate_gws_device(plat, ver, run_date, &empty)
                .status,
            SupportStatus::NoPublishedEndDate
        );
    }

    // Chrome browser: M159 (Stable), M158 (inclusive today), M156 (Extended Stable), M160 (Beta)
    // supported; M157 & M155 unsupported; 0 Unknown.
    assert_eq!(
        catalog.evaluate_gws_chrome(159, run_date, &empty).status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog.evaluate_gws_chrome(158, run_date, &empty).status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog.evaluate_gws_chrome(156, run_date, &empty).status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog.evaluate_gws_chrome(160, run_date, &empty).status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog.evaluate_gws_chrome(157, run_date, &empty).status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog.evaluate_gws_chrome(0, run_date, &empty).status,
        SupportStatus::Unknown
    );

    let mut chrome_ovr = BTreeMap::new();
    chrome_ovr.insert("chrome:157".to_owned(), date(2027, 2, 1));
    assert_eq!(
        catalog
            .evaluate_gws_chrome(157, run_date, &chrome_ovr)
            .status,
        SupportStatus::Supported
    );
}

#[test]
fn evaluate_os_release_currency_separates_ism_1407_from_ism_1501_across_all_five_os_services() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_currency = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    assert_eq!(
        status_for_currency(ReleaseCurrency::Latest),
        CurrencyStatus::Current
    );
    assert_eq!(
        status_for_currency(ReleaseCurrency::Previous),
        CurrencyStatus::Current
    );
    assert_eq!(
        status_for_currency(ReleaseCurrency::Older),
        CurrencyStatus::Outdated
    );

    // 1. AWS SSM: Windows Server 2019 & Ubuntu 22.04 are vendor-supported (ISM-1501 PASS)
    //    but older than N / N-1 (ISM-1407 FAIL).
    assert_eq!(
        catalog
            .evaluate_aws_ssm("Ubuntu", "22.04", run_date, &empty_dates)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_aws_ssm_currency("Ubuntu", "22.04", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_aws_ssm_currency("Ubuntu", "24.04", &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_aws_ssm_currency("Bottlerocket OS", "1.25.0", &empty_currency)
            .status,
        CurrencyStatus::NoPublishedCurrencyRule
    );

    // 2. GCP VM: Ubuntu Pro 22.04 is vendor-supported until 2032 (ISM-1501 PASS)
    //    yet older than N / N-1 (ISM-1407 FAIL).
    let pro_2204 = vec![
        "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts".to_owned(),
    ];
    assert_eq!(
        catalog
            .evaluate_gcp_vm("ubuntu", "22.04", &pro_2204, run_date, &empty_dates)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("ubuntu", "22.04", &pro_2204, &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("cos", "129", &[], &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("cos", "125", &[], &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("fedora-coreos", "stable", &[], &empty_currency)
            .status,
        CurrencyStatus::NoPublishedCurrencyRule
    );

    // 349-4: Versioned GCP boot-disk license overrides only apply when osInfo.shortName and
    // osInfo.version match that license's release (matching Azure Ubuntu Pro gating).
    let pro_2004_uri = "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2004-lts";
    let pro_2004 = vec![pro_2004_uri.to_owned()];
    let mut stale_lic_curr = BTreeMap::new();
    stale_lic_curr.insert("ubuntu-pro-2004-lts".to_owned(), ReleaseCurrency::Older);
    let upgraded_gcp_curr =
        catalog.evaluate_gcp_vm_currency("ubuntu", "24.04", &pro_2004, &stale_lic_curr);
    assert_eq!(upgraded_gcp_curr.status, CurrencyStatus::Current);
    assert!(upgraded_gcp_curr.matched_license.is_none());

    let mut stale_lic_pass_curr = BTreeMap::new();
    stale_lic_pass_curr.insert("ubuntu-pro-2004-lts".to_owned(), ReleaseCurrency::Latest);
    assert_eq!(
        catalog
            .evaluate_gcp_vm_currency("custom-os", "1.0", &pro_2004, &stale_lic_pass_curr)
            .status,
        CurrencyStatus::Unknown
    );
    let mut stale_lic_dates = BTreeMap::new();
    stale_lic_dates.insert("ubuntu-pro-2004-lts".to_owned(), date(2035, 1, 1));
    assert_eq!(
        catalog
            .evaluate_gcp_vm("custom-os", "1.0", &pro_2004, run_date, &stale_lic_dates)
            .status,
        SupportStatus::Unknown
    );
    // Matching ubuntu 20.04 still honors the ubuntu-pro-2004-lts override.
    let matched_lic_curr =
        catalog.evaluate_gcp_vm_currency("ubuntu", "20.04", &pro_2004, &stale_lic_pass_curr);
    assert_eq!(matched_lic_curr.status, CurrencyStatus::Current);
    assert_eq!(
        matched_lic_curr.matched_license.as_deref(),
        Some("ubuntu-pro-2004-lts")
    );

    // 3. Azure VM: SLES 15 SP7 (EOS 2031-07-31) is supported (ISM-1501 PASS) but Older than
    //    SLES 16.1 (Latest) / 16.0 (Previous) (ISM-1407 FAIL).
    assert_eq!(
        catalog
            .evaluate_azure_vm("", "", "sles-15-sp7-basic", "gen2", run_date, &empty_dates)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("", "", "sles-15-sp7-basic", "gen2", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency(
                "Windows Server 2025",
                "10.0.26100",
                "",
                "",
                &empty_currency
            )
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency(
                "",
                "",
                "flatcar-container-linux",
                "stable",
                &empty_currency
            )
            .status,
        CurrencyStatus::NoPublishedCurrencyRule
    );
    // Q3: an already-EOL N-1 release (Azure Linux 2.0, EOS 2025-11-30) fails ISM-1501 while
    // keeping releaseCurrency = previous for ISM-1407.
    assert_eq!(
        catalog
            .evaluate_azure_vm("Azure Linux", "2.0", "", "", run_date, &empty_dates)
            .status,
        SupportStatus::Unsupported
    );
    assert!(matches!(
        catalog
            .evaluate_azure_vm_currency("Azure Linux", "2.0", "", "", &empty_currency)
            .provenance,
        CurrencyProvenance::LifecycleCatalog {
            release_currency: Some(ReleaseCurrency::Previous),
            ..
        }
    ));

    // 4. Entra ID: macOS 27 & 26 / Android 17 & 16 are Current (even without EOS dates!),
    //    whereas macOS 15 / Android 15 / Windows Server 2019 are Outdated.
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("macos", "27.1", &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("macos", "26.4", &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("macos", "15.7", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("android", "16.0", &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("android", "15.0", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_entra_device_currency("windows-server", "10.0.17763", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );

    // 5. Google Workspace: ChromeOS M150 LTS is supported (EOS 2027-03-23 -> ISM-1501 PASS)
    //    but older than Stable N/N-1 M158/M156 (ISM-1407 FAIL unless overridden).
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "150.0", run_date, &empty_dates)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device_currency("chromeos", "150.0", &empty_currency)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_gws_device_currency("chromeos", "158.0", &empty_currency)
            .status,
        CurrencyStatus::Current
    );
    assert_eq!(
        catalog
            .evaluate_gws_device_currency("chromeos", "156.0", &empty_currency)
            .status,
        CurrencyStatus::Current
    );

    // Workspace release_currency_overrides take precedence over the shipped catalog.
    let mut ovr = BTreeMap::new();
    ovr.insert("chromeos:150".to_owned(), ReleaseCurrency::Previous);
    let overridden = catalog.evaluate_gws_device_currency("chromeos", "150.0", &ovr);
    assert_eq!(overridden.status, CurrencyStatus::Current);
    assert_eq!(
        overridden.provenance,
        CurrencyProvenance::WorkspaceOverride {
            key: "chromeos:150".to_owned(),
            release_currency: ReleaseCurrency::Previous,
        }
    );
    assert!(
        overridden
            .provenance_summary()
            .contains("release_currency_overrides")
    );
}

#[test]
fn azure_app_service_netfx_v4_0_v2_0_and_patch_version_fallbacks() {
    let catalog = shipped();
    let empty = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // Azure App Service `netFrameworkVersion: "v4.0"` means latest CLR 4 (.NET Framework 4.8),
    // which follows Windows OS lifecycle with no standalone EOS date (never 2016 EOL).
    let netfx4 = catalog.evaluate_azure_runtime("app-service", "dotnet:v4.0", run_date, &empty);
    assert_eq!(netfx4.status, SupportStatus::NoPublishedEndDate);
    assert!(matches!(
        netfx4.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            ref source_url,
            ..
        } if entry_id == "azure-rt-netfx-4-0"
            && source_url.contains("configure-language-dotnet-framework")
    ));

    // Azure App Service `netFrameworkVersion: "v2.0"` selects CLR 2 (.NET Framework 3.5 SP1, EOS 2029-01-09).
    let netfx2_ok =
        catalog.evaluate_azure_runtime("app-service", "dotnet:v2.0", date(2029, 1, 9), &empty);
    assert_eq!(netfx2_ok.status, SupportStatus::Supported);
    let netfx2_eol =
        catalog.evaluate_azure_runtime("app-service", "dotnet:v2.0", date(2029, 1, 10), &empty);
    assert_eq!(netfx2_eol.status, SupportStatus::Unsupported);

    // Windows SiteConfig patch-qualified runtime strings map to release-line catalog entries.
    for (runtime, expected) in [
        ("node:22.11.0", SupportStatus::Supported),
        ("node:~22.11.0", SupportStatus::Supported),
        ("node:20.18.0", SupportStatus::Unsupported),
        ("php:8.3.12", SupportStatus::Supported),
        ("php:8.0.30", SupportStatus::Unsupported),
        ("python:3.12.4", SupportStatus::Supported),
        ("python:3.10.14", SupportStatus::Unsupported),
        ("powershell:7.6.1", SupportStatus::Supported),
        ("powershell:7.4.6", SupportStatus::Unsupported),
        ("java:1.8.0_392", SupportStatus::Supported),
        ("java:1.8.0", SupportStatus::Supported),
        ("dotnet-isolated|8.0", SupportStatus::Unsupported),
        ("dotnet-isolated|10.0", SupportStatus::Supported),
        ("java|8", SupportStatus::Supported),
        ("java|17", SupportStatus::Supported),
        ("java|21", SupportStatus::Supported),
    ] {
        assert_eq!(
            catalog
                .evaluate_azure_runtime("app-service", runtime, run_date, &empty)
                .status,
            expected,
            "runtime {runtime} must resolve to {expected:?}"
        );
    }
}

#[test]
fn azure_vm_blank_version_and_stale_ubuntu_pro_override_never_bypass_os_version() {
    let catalog = shipped();
    let run_date = date(2026, 12, 8);
    let mut date_ovr = BTreeMap::new();
    date_ovr.insert("ubuntu-pro-2004-lts".to_owned(), date(2030, 5, 31));
    let mut curr_ovr = BTreeMap::new();
    curr_ovr.insert("ubuntu-pro-2004-lts".to_owned(), ReleaseCurrency::Latest);

    // Blank osVersion on a running Ubuntu VM must never pass via immutable Marketplace Pro license.
    let blank_eos = catalog.evaluate_azure_vm(
        "ubuntu",
        "",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        run_date,
        &date_ovr,
    );
    assert_eq!(blank_eos.status, SupportStatus::Unknown);
    assert!(blank_eos.matched_license.is_none());
    assert!(
        super::LifecycleCatalog::evaluate_azure_vm_override(
            "ubuntu",
            "",
            "0001-com-ubuntu-pro-focal",
            "pro-20_04-lts-gen2",
            run_date,
            &date_ovr,
        )
        .is_none()
    );

    let blank_curr = catalog.evaluate_azure_vm_currency(
        "ubuntu",
        "",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        &curr_ovr,
    );
    assert_eq!(blank_curr.status, CurrencyStatus::Unknown);
    assert!(blank_curr.matched_license.is_none());
    assert!(
        super::LifecycleCatalog::evaluate_azure_vm_currency_override(
            "ubuntu",
            "",
            "0001-com-ubuntu-pro-focal",
            "pro-20_04-lts-gen2",
            &curr_ovr,
        )
        .is_none()
    );

    // In-place upgrade from 20.04 Pro to 24.04 must ignore stale ubuntu-pro-2004-lts overrides.
    date_ovr.insert("ubuntu:24.04".to_owned(), date(2025, 1, 1));
    let upgraded_eos = catalog.evaluate_azure_vm(
        "ubuntu",
        "24.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        run_date,
        &date_ovr,
    );
    assert_eq!(upgraded_eos.status, SupportStatus::Unsupported);
    assert!(upgraded_eos.matched_license.is_none());

    curr_ovr.insert("ubuntu:24.04".to_owned(), ReleaseCurrency::Older);
    let upgraded_curr = catalog.evaluate_azure_vm_currency(
        "ubuntu",
        "24.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        &curr_ovr,
    );
    assert_eq!(upgraded_curr.status, CurrencyStatus::Outdated);
    assert!(upgraded_curr.matched_license.is_none());

    // Bare OS-name and bare SKU overrides must never match a blank or EOL VM version (349-3).
    let mut bare_dates = BTreeMap::new();
    bare_dates.insert("ubuntu".to_owned(), date(2030, 12, 31));
    bare_dates.insert("gen2".to_owned(), date(2030, 12, 31));
    let mut bare_curr = BTreeMap::new();
    bare_curr.insert("ubuntu".to_owned(), ReleaseCurrency::Latest);
    bare_curr.insert("gen2".to_owned(), ReleaseCurrency::Latest);

    assert_eq!(
        catalog
            .evaluate_azure_vm("Ubuntu", "", "", "", run_date, &bare_dates)
            .status,
        SupportStatus::Unknown
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("Ubuntu", "", "", "", &bare_curr)
            .status,
        CurrencyStatus::Unknown
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm("Ubuntu", "16.04", "", "", run_date, &bare_dates)
            .status,
        SupportStatus::Unsupported
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("Ubuntu", "16.04", "", "", &bare_curr)
            .status,
        CurrencyStatus::Outdated
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm("", "", "custom-unknown", "gen2", run_date, &bare_dates)
            .status,
        SupportStatus::Unknown
    );
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("", "", "custom-unknown", "gen2", &bare_curr)
            .status,
        CurrencyStatus::Unknown
    );

    // Stale version in osName ("Ubuntu 20.04 LTS") must yield to newer osVersion ("24.04") so
    // an in-place-upgraded Ubuntu Pro VM resolves to 24.04 and never satisfies 20.04 Pro gating.
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();
    let stale_name_eos = catalog.evaluate_azure_vm(
        "Ubuntu 20.04 LTS",
        "24.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        run_date,
        &empty_dates,
    );
    assert_eq!(stale_name_eos.status, SupportStatus::Supported);
    assert!(stale_name_eos.matched_license.is_none());
    assert!(matches!(
        stale_name_eos.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-ubuntu-24-04"
    ));
    let stale_name_curr = catalog.evaluate_azure_vm_currency(
        "Ubuntu 20.04 LTS",
        "24.04",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        &empty_curr,
    );
    assert_eq!(stale_name_curr.status, CurrencyStatus::Current);
    assert!(stale_name_curr.matched_license.is_none());
}

#[test]
fn azure_vm_real_windows_nt_linux_qualified_versions_sles_prefix_and_skus() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // Real Azure Windows VM Agent `instanceView.osVersion` strings ("Microsoft Windows NT ...").
    let win11_nt = catalog.evaluate_azure_vm(
        "Windows 11 Enterprise",
        "Microsoft Windows NT 10.0.26200.0",
        "",
        "",
        run_date,
        &empty_dates,
    );
    assert_eq!(win11_nt.status, SupportStatus::Supported);
    assert!(matches!(
        win11_nt.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            end_of_support_date: Some(eos),
            ..
        } if entry_id == "azure-vm-windows-11-enterprise-25h2-build" && eos == date(2028, 10, 10)
    ));
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency(
                "Windows 11 Enterprise",
                "Microsoft Windows NT 10.0.26200.0",
                "",
                "",
                &empty_curr,
            )
            .status,
        CurrencyStatus::Current
    );

    // Q4: Edition-specific Windows 11 24H2 dates on azure-vm (Enterprise/Education -> 2027-10-12,
    // Home/Pro/Pro Education/SE/unknown -> 2026-10-13; releaseCurrency stays older; overrides win).
    for ent_name in [
        "Windows 11 Enterprise",
        "Windows 11 Enterprise multi-session",
        "Windows 11 Education",
    ] {
        let ent = catalog.evaluate_azure_vm(
            ent_name,
            "Microsoft Windows NT 10.0.26100.0",
            "",
            "",
            run_date,
            &empty_dates,
        );
        assert_eq!(ent.status, SupportStatus::Supported, "osName={ent_name}");
        assert!(matches!(
            ent.provenance,
            DecisionProvenance::LifecycleCatalog {
                ref entry_id,
                end_of_support_date: Some(eos),
                ..
            } if entry_id == "azure-vm-windows-11-enterprise-24h2-build"
                && eos == date(2027, 10, 12)
        ));
        assert_eq!(
            catalog
                .evaluate_azure_vm_currency(
                    ent_name,
                    "Microsoft Windows NT 10.0.26100.0",
                    "",
                    "",
                    &empty_curr,
                )
                .status,
            CurrencyStatus::Outdated
        );
    }
    for pro_name in [
        "Windows 11 Pro",
        "Windows 11 Pro Education",
        "Windows 11 Pro for Workstations",
        "Windows 11 SE",
        "Windows 11",
    ] {
        let pro = catalog.evaluate_azure_vm(
            pro_name,
            "Microsoft Windows NT 10.0.26100.0",
            "",
            "",
            run_date,
            &empty_dates,
        );
        assert_eq!(pro.status, SupportStatus::Unsupported, "osName={pro_name}");
        assert!(matches!(
            pro.provenance,
            DecisionProvenance::LifecycleCatalog {
                ref entry_id,
                end_of_support_date: Some(eos),
                ..
            } if entry_id == "azure-vm-windows-11-24h2-build" && eos == date(2026, 10, 13)
        ));
    }
    let mut win11_ovr = BTreeMap::new();
    win11_ovr.insert("windows 11:10.0.26100".to_owned(), date(2025, 1, 1));
    assert_eq!(
        catalog
            .evaluate_azure_vm(
                "Windows 11 Enterprise",
                "Microsoft Windows NT 10.0.26100.0",
                "",
                "",
                run_date,
                &win11_ovr,
            )
            .status,
        SupportStatus::Unsupported
    );

    let win2022_nt = catalog.evaluate_azure_vm(
        "Windows Server",
        "Microsoft Windows NT 10.0.20348.2700",
        "",
        "",
        run_date,
        &empty_dates,
    );
    assert_eq!(win2022_nt.status, SupportStatus::Supported);
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency(
                "Windows Server",
                "Microsoft Windows NT 10.0.20348.2700",
                "",
                "",
                &empty_curr,
            )
            .status,
        CurrencyStatus::Current
    );

    // Linux trailing qualifiers ("24.04 LTS", "12 (bookworm)", "9.4 (Plow)") and SLES/openSUSE patch versions.
    for (name, ver, expected_eos, expected_curr) in [
        (
            "Ubuntu",
            "24.04 LTS",
            SupportStatus::Supported,
            CurrencyStatus::Current,
        ),
        (
            "Debian GNU/Linux",
            "12 (bookworm)",
            SupportStatus::Supported,
            CurrencyStatus::Current,
        ),
        (
            "Red Hat Enterprise Linux",
            "9.4 (Plow)",
            SupportStatus::Supported,
            CurrencyStatus::Current,
        ),
        (
            "SLES",
            "15.7.1",
            SupportStatus::Supported,
            CurrencyStatus::Outdated,
        ),
        (
            "openSUSE Leap",
            "16.0.1",
            SupportStatus::Supported,
            CurrencyStatus::Current,
        ),
    ] {
        assert_eq!(
            catalog
                .evaluate_azure_vm(name, ver, "", "", run_date, &empty_dates)
                .status,
            expected_eos,
            "{name} {ver} EOS mismatch"
        );
        assert_eq!(
            catalog
                .evaluate_azure_vm_currency(name, ver, "", "", &empty_curr)
                .status,
            expected_curr,
            "{name} {ver} currency mismatch"
        );
    }

    // Matching Ubuntu 20.04 LTS qualifier still activates Ubuntu Pro 20.04 license.
    let pro_lts = catalog.evaluate_azure_vm(
        "Ubuntu",
        "20.04 LTS",
        "0001-com-ubuntu-pro-focal",
        "pro-20_04-lts-gen2",
        run_date,
        &empty_dates,
    );
    assert_eq!(pro_lts.status, SupportStatus::Supported);
    assert_eq!(
        pro_lts.matched_license.as_deref(),
        Some("ubuntu-pro-2004-lts")
    );

    // Deallocated 2012_R2_Datacenter and RHEL 9lvm-gen2 SKUs match their exact catalog entries.
    let win2012r2_sku = catalog.evaluate_azure_vm(
        "",
        "",
        "WindowsServer",
        "2012_R2_Datacenter",
        run_date,
        &empty_dates,
    );
    assert_eq!(win2012r2_sku.status, SupportStatus::Unsupported);
    assert!(matches!(
        win2012r2_sku.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
        if entry_id == "azure-vm-windows-server-2012-r2"
    ));

    let rhel_lvm = catalog.evaluate_azure_vm("", "", "RHEL", "9lvm-gen2", run_date, &empty_dates);
    assert_eq!(rhel_lvm.status, SupportStatus::Supported);
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("", "", "RHEL", "9lvm-gen2", &empty_curr)
            .status,
        CurrencyStatus::Current
    );

    // 349-2: Deallocated openSUSE must match opensuse-leap (never shadowed by suse), and
    // hyphenated <major>-<minor> tokens in SUSE/openSUSE Marketplace offers/SKUs must resolve.
    let leap_15_6 =
        catalog.evaluate_azure_vm("", "", "openSUSE-Leap", "15_6", run_date, &empty_dates);
    assert_eq!(leap_15_6.status, SupportStatus::Unsupported);
    assert!(matches!(
        leap_15_6.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            end_of_support_date: Some(eos),
            ..
        } if entry_id == "azure-vm-opensuse-leap-15-6" && eos == date(2026, 4, 30)
    ));
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency("", "", "openSUSE-Leap", "15_6", &empty_curr)
            .status,
        CurrencyStatus::Current
    );

    let leap_15_6_hyphen =
        catalog.evaluate_azure_vm("", "", "opensuse-leap-15-6", "gen2", run_date, &empty_dates);
    assert!(matches!(
        leap_15_6_hyphen.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-opensuse-leap-15-6"
    ));

    let leap_16_0_hyphen =
        catalog.evaluate_azure_vm("", "", "opensuse-leap-16-0", "gen2", run_date, &empty_dates);
    assert_eq!(leap_16_0_hyphen.status, SupportStatus::Supported);
    assert!(matches!(
        leap_16_0_hyphen.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-opensuse-leap-16-0"
    ));

    let sles_16_0_hyphen =
        catalog.evaluate_azure_vm("", "", "sles-16-0", "gen2", run_date, &empty_dates);
    assert_eq!(sles_16_0_hyphen.status, SupportStatus::Supported);
    assert!(matches!(
        sles_16_0_hyphen.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-sles-16-0"
    ));

    // 349-5: Canonical unified Ubuntu 24.04 Pro SKUs (`ubuntu-pro`, `ubuntu-pro-*`, `*-pro`).
    for sku in ["ubuntu-pro", "ubuntu-pro-gen1", "server-pro"] {
        let unified_running = catalog.evaluate_azure_vm(
            "Ubuntu",
            "24.04",
            "ubuntu-24_04-lts",
            sku,
            date(2031, 1, 1),
            &empty_dates,
        );
        assert_eq!(
            unified_running.status,
            SupportStatus::Supported,
            "sku={sku}"
        );
        assert_eq!(
            unified_running.matched_license.as_deref(),
            Some("ubuntu-pro-2404-lts"),
            "sku={sku}"
        );
        assert!(matches!(
            unified_running.provenance,
            DecisionProvenance::LifecycleCatalog {
                ref entry_id,
                end_of_support_date: Some(eos),
                ..
            } if entry_id == "azure-vm-ubuntu-pro-24-04" && eos == date(2034, 5, 31)
        ));
    }
    let unified_dealloc = catalog.evaluate_azure_vm(
        "",
        "",
        "ubuntu-24_04-lts",
        "ubuntu-pro",
        date(2031, 1, 1),
        &empty_dates,
    );
    assert_eq!(unified_dealloc.status, SupportStatus::Supported);
    assert_eq!(
        unified_dealloc.matched_license.as_deref(),
        Some("ubuntu-pro-2404-lts")
    );

    // 349-6: Single-digit Oracle Linux SKUs (`ol7`, `ol9`) while keeping `10` ahead of single digits.
    let ol7 = catalog.evaluate_azure_vm(
        "",
        "",
        "Oracle-Linux",
        "ol7-lvm-gen2",
        run_date,
        &empty_dates,
    );
    assert_eq!(ol7.status, SupportStatus::Unsupported);
    assert!(matches!(
        ol7.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-oracle-linux-7"
    ));
    let ol9 = catalog.evaluate_azure_vm(
        "",
        "",
        "Oracle-Linux",
        "ol9-lvm-gen2",
        run_date,
        &empty_dates,
    );
    assert_eq!(ol9.status, SupportStatus::Supported);
    assert!(matches!(
        ol9.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-oracle-linux-9"
    ));
    let ol10 = catalog.evaluate_azure_vm(
        "",
        "",
        "Oracle-Linux",
        "ol10-lvm-gen2",
        run_date,
        &empty_dates,
    );
    assert_eq!(ol10.status, SupportStatus::Supported);
    assert!(matches!(
        ol10.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-oracle-linux-10"
    ));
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
fn chromeos_post_m152_follows_even_milestone_stable_schedule() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();

    // Current ChromeOS Stable M158 is supported past 2026-12-08 until M160 reaches ChromeOS
    // Stable on 2027-01-06, and is the sole ChromeOS milestone marked Latest.
    let m158_today = catalog.evaluate_gws_device(
        "chromeos",
        "158.0.8127.123",
        date(2026, 12, 8),
        &empty_dates,
    );
    assert_eq!(m158_today.status, SupportStatus::Supported);
    assert!(matches!(
        m158_today.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            end_of_support_date: Some(eos),
            ref source_url,
            ..
        } if entry_id == "gws-device-chromeos-158"
            && eos == date(2027, 1, 6)
            && source_url.ends_with("mstone=160")
    ));
    assert_eq!(
        catalog
            .evaluate_gws_device(
                "chromeos",
                "158.0.8127.123",
                date(2026, 12, 9),
                &empty_dates
            )
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "158.0.8127.123", date(2027, 1, 6), &empty_dates)
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device("chromeos", "158.0.8127.123", date(2027, 1, 7), &empty_dates)
            .status,
        SupportStatus::Unsupported
    );
    let m158_curr = catalog.evaluate_gws_device_currency("chromeos", "158.0.8127.123", &empty_curr);
    assert_eq!(m158_curr.status, CurrencyStatus::Current);
    assert!(matches!(
        m158_curr.provenance,
        CurrencyProvenance::LifecycleCatalog {
            ref entry_id,
            release_currency: Some(ReleaseCurrency::Latest),
            ..
        } if entry_id == "gws-device-chromeos-158"
    ));

    // N-1 ChromeOS Stable M156 is marked Previous and superseded on M158's ChromeOS Stable date.
    let m156_curr = catalog.evaluate_gws_device_currency("chromeos", "156.0.8078.102", &empty_curr);
    assert_eq!(m156_curr.status, CurrencyStatus::Current);
    assert!(matches!(
        m156_curr.provenance,
        CurrencyProvenance::LifecycleCatalog {
            ref entry_id,
            release_currency: Some(ReleaseCurrency::Previous),
            ..
        } if entry_id == "gws-device-chromeos-156"
    ));
    assert_eq!(
        catalog
            .evaluate_gws_device(
                "chromeos",
                "156.0.8078.102",
                date(2026, 11, 18),
                &empty_dates
            )
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device(
                "chromeos",
                "156.0.8078.102",
                date(2026, 11, 19),
                &empty_dates
            )
            .status,
        SupportStatus::Unsupported
    );

    // Beta-only M159 uses ChromiumDash latest_beta (2026-12-10) consistently with odd Beta-only
    // milestones 153/155/157, and neither M159 nor unreleased M160 is marked Latest.
    assert_eq!(
        catalog
            .evaluate_gws_device(
                "chromeos",
                "159.0.8154.54",
                date(2026, 12, 10),
                &empty_dates
            )
            .status,
        SupportStatus::Supported
    );
    assert_eq!(
        catalog
            .evaluate_gws_device(
                "chromeos",
                "159.0.8154.54",
                date(2026, 12, 11),
                &empty_dates
            )
            .status,
        SupportStatus::Unsupported
    );
    let m159_curr = catalog.evaluate_gws_device_currency("chromeos", "159.0.8154.54", &empty_curr);
    assert_eq!(m159_curr.status, CurrencyStatus::NoPublishedCurrencyRule);
    let m160_curr = catalog.evaluate_gws_device_currency("chromeos", "160.0.8171.0", &empty_curr);
    assert_eq!(m160_curr.status, CurrencyStatus::NoPublishedCurrencyRule);

    let latest_chromeos: Vec<&str> = catalog
        .entries
        .iter()
        .filter(|e| {
            e.service == LifecycleService::GoogleWorkspaceDevice
                && e.platform == "chromeos"
                && e.release_currency == Some(ReleaseCurrency::Latest)
        })
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(latest_chromeos, vec!["gws-device-chromeos-158"]);
}

#[test]
fn azure_vm_pre_22h2_windows_10_releases_fail_deterministically() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // Running EOL Windows 10 21H2 and 1507 via NT build strings.
    let w10_21h2 = catalog.evaluate_azure_vm(
        "Windows 10 Pro",
        "Microsoft Windows NT 10.0.19044.0",
        "",
        "",
        run_date,
        &empty_dates,
    );
    assert_eq!(w10_21h2.status, SupportStatus::Unsupported);
    assert!(matches!(
        w10_21h2.provenance,
        DecisionProvenance::LifecycleCatalog {
            ref entry_id,
            end_of_support_date: Some(eos),
            ..
        } if entry_id == "azure-vm-windows-10-21h2-build" && eos == date(2023, 6, 13)
    ));
    assert_eq!(
        catalog
            .evaluate_azure_vm_currency(
                "Windows 10 Pro",
                "Microsoft Windows NT 10.0.19044.0",
                "",
                "",
                &empty_curr,
            )
            .status,
        CurrencyStatus::Outdated
    );

    let w10_1507 = catalog.evaluate_azure_vm(
        "Windows 10 Pro",
        "Microsoft Windows NT 10.0.10240.16384",
        "",
        "",
        run_date,
        &empty_dates,
    );
    assert_eq!(w10_1507.status, SupportStatus::Unsupported);
    assert!(matches!(
        w10_1507.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-windows-10-1507-build"
    ));

    // Deallocated Marketplace SKUs for both H-format (21h2) and numeric (2004, 1809) Win10 releases.
    for (sku, expected_id) in [
        ("win10-21h2-pro-g2", "azure-vm-windows-10-21h2"),
        ("win10-2004-pro-g2", "azure-vm-windows-10-2004"),
        ("win10-1809-pro-g2", "azure-vm-windows-10-1809"),
    ] {
        let dec = catalog.evaluate_azure_vm("", "", "Windows-10", sku, run_date, &empty_dates);
        assert_eq!(dec.status, SupportStatus::Unsupported, "sku={sku}");
        assert!(
            matches!(
                dec.provenance,
                DecisionProvenance::LifecycleCatalog { ref entry_id, .. } if entry_id == expected_id
            ),
            "sku={sku} got {:?}",
            dec.provenance
        );
    }

    // Dotted build revision `.2004` on Windows 10 22H2 must stay on 22H2, not match feature 2004.
    let w10_22h2 = catalog.evaluate_azure_vm(
        "Windows 10 Pro",
        "Microsoft Windows NT 10.0.19045.2004",
        "",
        "",
        run_date,
        &empty_dates,
    );
    assert!(matches!(
        w10_22h2.provenance,
        DecisionProvenance::LifecycleCatalog { ref entry_id, .. }
            if entry_id == "azure-vm-windows-10-22h2-build"
    ));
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
        let eol = catalog.evaluate_azure_vm(
            os_name,
            os_version,
            offer,
            sku,
            run_date,
            &empty_dates,
        );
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
        let curr = catalog.evaluate_azure_vm_currency(
            os_name,
            os_version,
            offer,
            sku,
            &empty_curr,
        );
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
        let eol = catalog.evaluate_azure_vm(
            os_name,
            os_version,
            offer,
            sku,
            run_date,
            &empty_dates,
        );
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
        let curr = catalog.evaluate_azure_vm_currency(
            os_name,
            os_version,
            offer,
            sku,
            &empty_curr,
        );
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
        let eol = catalog.evaluate_azure_vm(
            os_name,
            os_version,
            offer,
            sku,
            run_date,
            &empty_dates,
        );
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
        let curr = catalog.evaluate_azure_vm_currency(
            os_name,
            os_version,
            offer,
            sku,
            &empty_curr,
        );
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
        let eol_today = catalog.evaluate_azure_vm(
            os_name,
            os_version,
            offer,
            sku,
            run_date,
            &empty_dates,
        );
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
fn azure_vm_windows_11_deallocated_enterprise_and_avd_skus_match_running_verdicts() {
    let catalog = shipped();
    let empty_dates = BTreeMap::new();
    let empty_curr = BTreeMap::new();
    let run_date = date(2026, 12, 8);

    // On 2026-12-08, Windows 11 24H2 Enterprise/Education is Supported (EOS 2027-10-12) while
    // Home/Pro is Unsupported (EOS 2026-10-13); both are Older for ISM-1407. Running and
    // deallocated hosts of the same official Azure Marketplace SKU must produce the same verdict.
    for (os_name, offer, sku, expected_status, expected_eos) in [
        (
            "Windows 11 Enterprise",
            "windows-11",
            "win11-24h2-ent",
            SupportStatus::Supported,
            date(2027, 10, 12),
        ),
        (
            "Windows 11 Enterprise N",
            "windows-11",
            "win11-24h2-entn",
            SupportStatus::Supported,
            date(2027, 10, 12),
        ),
        (
            "Windows 11 Enterprise multi-session",
            "windows-11",
            "win11-24h2-avd",
            SupportStatus::Supported,
            date(2027, 10, 12),
        ),
        (
            "Windows 11 Enterprise multi-session",
            "office-365",
            "win11-24h2-avd-m365",
            SupportStatus::Supported,
            date(2027, 10, 12),
        ),
        (
            "Windows 11 Enterprise",
            "windows-ent-cpc",
            "win11-24h2-ent-cpc",
            SupportStatus::Supported,
            date(2027, 10, 12),
        ),
        (
            "Windows 11 Pro",
            "windows-11",
            "win11-24h2-pro",
            SupportStatus::Unsupported,
            date(2026, 10, 13),
        ),
        (
            "Windows 11 Pro N",
            "windows-11",
            "win11-24h2-pron",
            SupportStatus::Unsupported,
            date(2026, 10, 13),
        ),
        (
            "Windows 11 Pro",
            "windows-11",
            "win11-24h2-pro-zh-cn",
            SupportStatus::Unsupported,
            date(2026, 10, 13),
        ),
    ] {
        let running = catalog.evaluate_azure_vm(
            os_name,
            "Microsoft Windows NT 10.0.26100.10248",
            offer,
            sku,
            run_date,
            &empty_dates,
        );
        let deallocated = catalog.evaluate_azure_vm("", "", offer, sku, run_date, &empty_dates);
        assert_eq!(
            running.status, expected_status,
            "running status mismatch for {offer}/{sku}"
        );
        assert_eq!(
            deallocated.status, running.status,
            "deallocated status flipped for {offer}/{sku}"
        );
        assert!(
            matches!(
                deallocated.provenance,
                DecisionProvenance::LifecycleCatalog {
                    end_of_support_date: Some(eos),
                    ..
                } if eos == expected_eos
            ),
            "deallocated EOS mismatch for {offer}/{sku}: {:?}",
            deallocated.provenance
        );
        let running_curr = catalog.evaluate_azure_vm_currency(
            os_name,
            "Microsoft Windows NT 10.0.26100.10248",
            offer,
            sku,
            &empty_curr,
        );
        let dealloc_curr = catalog.evaluate_azure_vm_currency("", "", offer, sku, &empty_curr);
        assert_eq!(running_curr.status, CurrencyStatus::Outdated);
        assert_eq!(dealloc_curr.status, running_curr.status);
    }

    // Education SKU token gets Enterprise/Education date, while Pro Education matches Pro first.
    let edu = catalog.evaluate_azure_vm(
        "",
        "",
        "windows-11",
        "win11-24h2-edu",
        run_date,
        &empty_dates,
    );
    assert_eq!(edu.status, SupportStatus::Supported);
    let pro_edu = catalog.evaluate_azure_vm(
        "",
        "",
        "windows-11",
        "win11-24h2-pro-edu",
        run_date,
        &empty_dates,
    );
    assert_eq!(pro_edu.status, SupportStatus::Unsupported);
}

#[test]
fn gcp_vm_boot_disk_license_gate_covers_non_ubuntu_aliases_and_rejects_unknown() {
    let catalog = shipped();
    let run_date = date(2026, 12, 8);

    // 1. oracle-linux-* gates both platform (including aliases ol/oracle/oracle-linux) and major.
    let ol8_lic = vec![
        "https://www.googleapis.com/compute/v1/projects/oracle-linux-cloud/global/licenses/oracle-linux-8".to_owned(),
    ];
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
    let cos_lic = vec![
        "https://www.googleapis.com/compute/v1/projects/cos-cloud/global/licenses/cos".to_owned(),
    ];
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
            .evaluate_gcp_vm("opensuse-leap", "16.0", &leap_15_lic, run_date, &leap_15_dates)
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
    let unknown_lic = vec![
        "https://www.googleapis.com/compute/v1/projects/vendor-cloud/global/licenses/custom-vendor-lic"
            .to_owned(),
    ];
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
