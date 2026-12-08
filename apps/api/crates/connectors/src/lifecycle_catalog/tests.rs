use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDate;
use serde_json::{Value, json};

use super::{
    DecisionProvenance, FORMAT_VERSION, LifecycleService, SHIPPED, SupportStatus, VENDOR_DOMAINS,
    allowed_domains_for_vendor, parse, parse_https_host, require_valid, shipped, status_for_date,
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
    assert_eq!(catalog.catalog_version, "2026-12-07.1");
    assert!(!catalog.note.contains('\u{2014}'));
    assert!(
        catalog
            .entries
            .iter()
            .any(|e| e.service == LifecycleService::AwsSsm)
    );
    assert!(
        catalog
            .entries
            .iter()
            .any(|e| e.service == LifecycleService::GoogleCloudVm)
    );
    assert!(
        catalog
            .entries
            .iter()
            .any(|e| e.service == LifecycleService::GoogleCloudRuntime)
    );
    let al2023 = catalog
        .entry("aws-ssm-amazon-linux-2023")
        .expect("AL2023 entry present");
    assert_eq!(al2023.end_of_support_date, Some(date(2029, 6, 30)));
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
            .contains("lifecycle catalog v2026-12-07.1")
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
            catalog_version: "2026-12-07.1".to_owned(),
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
