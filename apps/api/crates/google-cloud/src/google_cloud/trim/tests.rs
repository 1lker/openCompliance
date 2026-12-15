//! Large-population export-fitting and offline replay tests covering all 34 Google Cloud rules,
//! priority classification, collision-safe omission keys, `BackupVaultIamInputs` judged trimming,
//! and `export_too_large` / `unread_check` fallbacks.

use std::{collections::BTreeSet, sync::OnceLock};

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{GAP_LABELS, PASSING_OR_INFO_LABELS, Priority, fit_check_result, priority};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Observation, Outcome, RuleIdentity, portable,
    },
    google_cloud::{
        Parameters,
        collect::{
            BackingCloudRunService, BigQueryDataset, BucketPolicy, InheritedPolicy, Project,
            ResourcePolicy, ServiceAccountKey, Snapshot,
        },
        essential_eight::{self, EssentialEightSettings, JUDGES},
        rules::{self, Evaluation, Fact, MAX_WORKSPACE_ID, RULES, RuleEvaluation},
        source::{Listing, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";
const ZONE: &str = "australia-southeast1-a";
const LOCATION: &str = "australia-southeast1";
const LONG_NAME_PAD: &str =
    "export-trim-padding-resource-identifier-segment-0123456789abcdef0123456789abcdef";

fn run_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn project() -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: None,
        ancestors: None,
    }
}

fn empty_snapshot() -> Snapshot {
    Snapshot {
        project: project(),
        iam_policy: Ok(json!({ "bindings": [] })),
        inherited_policies: None,
        service_accounts: Listing::default(),
        keys: Vec::new(),
        key_gaps: Vec::new(),
        buckets: Listing::default(),
        bucket_policies: Vec::new(),
        networks: Listing::default(),
        firewalls: Listing::default(),
        sql_instances: Listing::default(),
        backup_vaults: Listing::default(),
        backup_plans: Listing::default(),
        backup_plan_associations: Listing::default(),
        backup_locations: Listing::default(),
        backup_operations: Listing::default(),
        compute_instances: Listing::default(),
        osconfig_vuln_reports: Listing::default(),
        osconfig_inventories: Listing::default(),
        osconfig_policy_assignments: Listing::default(),
        osconfig_policy_reports: Listing::default(),
        enabled_services: Listing::default(),
        web_scanner_configs: Listing::default(),
        web_scanner_runs: Vec::new(),
        scc_findings: Listing::default(),
        logging_sinks: Listing::default(),
        logging_app_control_entries: Listing::default(),
        cloud_functions: Listing::default(),
        app_engine_services: Listing::default(),
        app_engine_versions: Listing::default(),
        gke_clusters: Listing::default(),
        cloud_run_locations: Listing::default(),
        cloud_run_services: Listing::default(),
        cloud_run_location_gaps: Vec::new(),
        cloud_run_service_policies: Vec::new(),
        cloud_functions_api_disabled: false,
        cloud_functions_v1: Listing::default(),
        cloud_function_policies: Vec::new(),
        cloud_function_backing_services: Vec::new(),
        kms_locations: Listing::default(),
        kms_key_rings: Listing::default(),
        kms_key_ring_gaps: Vec::new(),
        kms_key_ring_policies: Vec::new(),
        kms_crypto_keys: Listing::default(),
        kms_crypto_key_gaps: Vec::new(),
        kms_crypto_key_policies: Vec::new(),
        bq_datasets: Listing::default(),
        bq_dataset_details: Vec::new(),
        essential_contacts: Listing::default(),
        scc_services: Listing::default(),
        scc_threat_findings: Listing::default(),
        ancestor_sinks: Listing::default(),
        alert_policies: Listing::default(),
        log_buckets: Listing::default(),
    }
}

fn full_e8_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_approved_backup_admins(&["group:backup-admins@northwind.example"])
        .with_app_control_policy_assignment_ids(&["e8-app-control"])
        .with_plan_min_backup_retention_days(30)
        .with_max_backup_age_hours(24)
        .with_restore_test_interval_days(90)
        .with_vault_min_backup_retention_days(30)
        .with_require_backup_vault_cmek(true)
        .with_allowed_backup_vault_locations(&[LOCATION])
        .with_app_control_log_window_hours(24)
        .with_backup_buckets(&["northwind-backups"])
        .with_bucket_min_backup_retention_days(30)
        .with_triage_min_severity("low")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_low_triage_sla_hours(168)
}

fn evaluate_rule(
    rule: RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
) -> CheckResult {
    let now = run_time();
    let results = rules::results_with_settings(snapshot, parameters, e8_settings, now, now);
    results
        .into_iter()
        .find(|res| res.collection().rule.id == rule.id)
        .unwrap_or_else(|| panic!("missing result for rule {}", rule.id))
}

fn evaluate_rule_pair(
    first: RuleIdentity,
    second: RuleIdentity,
    snapshot: &Snapshot,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
) -> (CheckResult, CheckResult) {
    let now = run_time();
    let results = rules::results_with_settings(snapshot, parameters, e8_settings, now, now);
    let mut first_res = None;
    let mut second_res = None;
    for res in results {
        let id = res.collection().rule.id;
        if id == first.id {
            first_res = Some(res);
        } else if id == second.id {
            second_res = Some(res);
        }
    }
    (
        first_res.unwrap_or_else(|| panic!("missing result for rule {}", first.id)),
        second_res.unwrap_or_else(|| panic!("missing result for rule {}", second.id)),
    )
}

fn assert_fits_and_replays(result: &CheckResult, expected_outcome: Outcome) -> portable::Bundle {
    let rule_id = result.collection().rule.id;
    assert_eq!(
        result.outcome(),
        expected_outcome,
        "unexpected outcome for {rule_id}"
    );
    assert!(
        portable::fits(MAX_WORKSPACE_ID, result),
        "result for {rule_id} must fit portable::MAX_BYTES for MAX_WORKSPACE_ID"
    );
    let bundle = portable::export(MAX_WORKSPACE_ID, result)
        .unwrap_or_else(|err| panic!("export failed for {rule_id}: {err}"));
    let bytes = serde_json::to_vec(&bundle)
        .unwrap_or_else(|err| panic!("serialize failed for {rule_id}: {err}"));
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "exported bundle for {rule_id} is {} bytes, exceeding {}",
        bytes.len(),
        portable::MAX_BYTES
    );
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES)
            .unwrap_or_else(|err| panic!("offline replay failed for {rule_id}: {err}"));
    assert_eq!(
        verified.outcome,
        result.outcome(),
        "replayed outcome mismatch for {rule_id}"
    );
    bundle
}

fn readdress_and_verify(
    mut bundle: portable::Bundle,
    rule: RuleIdentity,
) -> std::io::Result<portable::Verification> {
    let mut doc = bundle.record.clone();
    doc.sort_all_objects();
    let record_bytes = serde_json::to_vec(&doc).expect("record must serialize");
    let record_digest = open_compliance_google_workspace::portable::digest(&record_bytes);
    let hex = record_digest
        .strip_prefix("sha256:")
        .expect("digest must have sha256: prefix");
    bundle.check_id = format!("{}-{hex}", rule.check_prefix);
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let bundle_digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(
        bytes.as_slice(),
        &bundle_digest,
        RULES.iter().copied(),
        &JUDGES,
    )
}

fn count_omitted_rows(result: &CheckResult) -> usize {
    result
        .observations()
        .iter()
        .filter(|obs| obs.key == "omitted-observations" && obs.label == "Not listed")
        .count()
}

fn has_label(result: &CheckResult, label: &str) -> bool {
    result.observations().iter().any(|o| o.label == label)
}

fn count_label(result: &CheckResult, label: &str) -> usize {
    result
        .observations()
        .iter()
        .filter(|o| o.label == label)
        .count()
}

fn obs(key: &str, label: &str) -> Observation {
    Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail: "detail".to_owned(),
        source: "source".to_owned(),
        observed_at: run_time(),
    }
}

fn record_verified_rule(verified: &mut BTreeSet<&'static str>, result: &CheckResult) {
    let rule_id = result.collection().rule.id;
    assert!(
        verified.insert(rule_id),
        "duplicate large-population verification for {rule_id}"
    );
}

#[test]
fn priority_classification_pins_all_gap_passing_failing_and_unknown_labels() {
    assert!(Priority::Gap < Priority::Failing);
    assert!(Priority::Failing < Priority::PassingOrInfo);

    // No duplicates within lists and zero overlap between Tier 0 and Tier 2.
    let gap_set: BTreeSet<&str> = GAP_LABELS.iter().copied().collect();
    assert_eq!(gap_set.len(), GAP_LABELS.len(), "duplicate GAP_LABELS");
    let pass_set: BTreeSet<&str> = PASSING_OR_INFO_LABELS.iter().copied().collect();
    assert_eq!(
        pass_set.len(),
        PASSING_OR_INFO_LABELS.len(),
        "duplicate PASSING_OR_INFO_LABELS"
    );
    assert!(
        gap_set.is_disjoint(&pass_set),
        "GAP_LABELS and PASSING_OR_INFO_LABELS must be disjoint"
    );

    // Prefix rule: `not-read-*` keys always classify as Gap regardless of label.
    assert_eq!(priority(&obs("not-read-0", "Anything else")), Priority::Gap);

    // Pin all Tier-0 gap labels (including critical_tests.rs, rules.rs, and essential_eight.rs).
    let expected_gap_labels = [
        "Not read",
        "Project allow policy not read",
        "Inherited allow policy not read",
        "Bucket policy not read",
        "Cloud Run service policy not read",
        "Cloud Function policy not read",
        "Backing Cloud Run service not read",
        "Backing Cloud Run policy not read",
        "KMS key ring policy not read",
        "KMS key policy not read",
        "BigQuery dataset not read",
        "BigQuery permission missing",
        "Cloud Functions API disabled",
        "Data Access audit log types incomplete",
        "Service accounts listing incomplete",
        "Firewall listing incomplete",
        "Cloud Run locations unreachable",
        "Cloud Run region not read",
        "Cloud Run services listing incomplete",
        "Cloud Functions v2 location unreachable",
        "Cloud Functions v1 location unreachable",
        "Cloud SQL listing incomplete",
        "Cloud KMS locations unreachable",
        "Cloud KMS key rings not read",
        "Cloud KMS key rings listing incomplete",
        "Cloud KMS crypto keys not read",
        "Cloud KMS crypto keys listing incomplete",
        "BigQuery datasets listing incomplete",
        "Key age unknown",
        "Required audit log types unset",
        "Cloud Run ingress unspecified",
        "Cloud Function unreadable",
        "Cloud Functions v1/v2 cross-check mismatch",
        "Backing Cloud Run ingress unspecified",
        "Retention count unreadable",
        "KMS key ring unreadable",
        "KMS key unreadable",
        "BigQuery dataset unreadable",
        "Approved backup admins unset",
        "No BackupVaults found",
        "No active BackupVaults",
        "No backup plan associations",
        "Vulnerability report missing",
        "Unmapped CVE severity",
        "Unparseable detection time",
        "VM scan report missing",
        "Scan timestamp unreadable",
        "No finished web scan run",
        "Web scan time unreadable",
        "No active vulnerability scanner targets",
        "Upstream fix status unreadable",
        "Unmapped SCC severity",
        "SCC timestamp unreadable",
        "OS Config not reporting",
        "Empty compliance report",
        "Unknown compliance state",
        "Application control assignments unset",
        "OS inventory missing",
        "Full Windows inventory missing",
        "OS release unreadable",
        "OS end-of-support date not published",
        "Unmapped OS release",
        "No discrete OS release currency rule",
        "Referenced backup plan missing",
        "Rule backup status missing",
        "Backup timestamp unreadable",
        "First backup pending",
        "Backup state unknown",
        "Minimum backup retention unset",
        "Maximum backup age unset",
        "Restore timestamp unreadable",
        "Restore test interval unset",
        "No restore operations observed",
        "Unparseable retention duration",
        "Unparseable effectiveTime",
        "BackupVault location unreadable",
        "BackupVault CMEK requirement unset",
        "Allowed BackupVault locations unset",
        "Log sink filter could not be evaluated",
        "Application control log window unset",
        "Application control log window unreadable",
        "Log entry timestamp unreadable",
        "Blocked application control events not observed",
        "Backup buckets unset",
        "Backup bucket not found",
        "Unparseable retention period",
        "Runtime unreadable",
        "Runtime end-of-support date not published",
        "Unmapped online service runtime",
        "Project number unknown",
        "Threat detection service not listed",
        "Threat detection state unknown",
        "No threat detector on",
        "Unmapped threat severity",
        "Threat finding time unreadable",
        "Triage setting unset",
        "Log alert policy not read",
        "Log alert policy state unknown",
        "Log analysis setting unset",
        "Log bucket lock unreadable",
        "Log bucket not read",
        "Sink bucket outside the project",
        "Sink bucket retention unreadable",
        "Log protection setting unset",
    ];
    for label in expected_gap_labels {
        assert_eq!(
            priority(&obs("item-1", label)),
            Priority::Gap,
            "expected Tier-0 Gap for label {label:?}"
        );
    }

    // Pin all Tier-2 passing/informational labels.
    let expected_passing_labels = [
        "Key within the age limit",
        "Public on purpose",
        "Inherited roles not read",
        "Inherited policies not read",
        "Audit log configuration",
        "Exempt firewall rule",
        "Private Cloud Run service",
        "Public invoker with internal ingress",
        "Private Cloud Function",
        "Automated backups enabled",
        "Supported OS release",
        "Latest or previous OS release",
        "Supported online service runtime",
        "No running VMs",
        "No Cloud Storage backup buckets",
        "Security contact",
        "Threat detection on",
        "Running VMs",
        "Threat detectors on",
        "No open threat findings",
        "Open threat findings",
        "Central log sink",
        "Log alert policy",
        "Locked log bucket",
        "Locked sink bucket",
    ];
    for label in expected_passing_labels {
        assert_eq!(
            priority(&obs("item-1", label)),
            Priority::PassingOrInfo,
            "expected Tier-2 PassingOrInfo for label {label:?}"
        );
    }

    // Failing labels (including tricky ones) and unknown future labels default to Tier 1.
    for label in [
        "Audit log exemption",
        "Container Scanning API disabled",
        "Public Cloud Run service",
        "Public Cloud Function",
        "Automated backups off",
        "Too few retained backups",
        "Key not rotated",
        "Public bucket",
        "Web scan run did not succeed",
        "No active log sink for application control",
        "No application control events logged",
        "Allowed application control events missing",
        "Security contact not valid",
        "No valid security contact",
        "Threat detection off",
        "Overdue threat finding",
        "Central log sink disabled",
        "Central log sink drops server logs",
        "No central log sink",
        "Log alert policy missing",
        "Log alert policy disabled",
        "Alert policy not log-based",
        "Log alert policy notifies no one",
        "No log analysis declared",
        "Log bucket not locked",
        "Log bucket not active",
        "Log retention too short",
        "Log bucket not found",
        "Sink bucket not locked",
        "Sink bucket retention too short",
        "Unapproved log administrator",
        "Public log administration grant",
        "Future unknown failing label",
    ] {
        assert_eq!(
            priority(&obs("item-1", label)),
            Priority::Failing,
            "expected Tier-1 Failing for label {label:?}"
        );
    }
}

#[test]
fn summary_key_avoids_collision_with_existing_observation_keys() {
    let now = run_time();
    let mut facts = vec![
        Fact {
            key: "omitted-observations".to_owned(),
            label: "Key not rotated",
            detail: "Pre-existing key matching default summary key.".to_owned(),
            source: "IAM serviceAccounts.keys.list",
        },
        Fact {
            key: "omitted-observations-summary".to_owned(),
            label: "Key age unknown",
            detail: "Pre-existing key matching first fallback summary key.".to_owned(),
            source: "IAM serviceAccounts.keys.list",
        },
    ];
    for i in 0..220 {
        facts.push(Fact {
            key: format!("key-pass-{i:03}"),
            label: "Key within the age limit",
            detail: format!(
                "Key key-pass-{LONG_NAME_PAD}-{i:03} of sa@{PROJECT}.iam.gserviceaccount.com is 5 days old; the limit is 90 days."
            ),
            source: "IAM serviceAccounts.keys.list",
        });
    }
    let eval = RuleEvaluation::from(Evaluation {
        outcome: Outcome::Failed,
        coverage: Coverage::complete(),
        facts,
    });
    let result = fit_check_result(&rules::KEYS_ROTATED, &project(), eval, now, now);
    assert_fits_and_replays(&result, Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key == "omitted-observations" && o.label == "Key not rotated")
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key == "omitted-observations-summary" && o.label == "Key age unknown")
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key == "omitted-observations-summary-1" && o.label == "Not listed")
    );
}

fn run_group_a_large_population_rules() -> BTreeSet<&'static str> {
    let now = run_time();
    let e8 = full_e8_settings();
    let mut verified_rules = BTreeSet::new();

    // #2: KEYS_ROTATED (220 wide passing keys before late failing key + late unknown-age gap + listing gap)
    {
        let mut snap = empty_snapshot();
        snap.service_accounts.items.push(json!({
            "email": format!("sa@{PROJECT}.iam.gserviceaccount.com")
        }));
        let fresh = (now - Duration::days(5)).to_rfc3339();
        let stale = (now - Duration::days(200)).to_rfc3339();
        for i in 0..220 {
            snap.keys.push(ServiceAccountKey {
                account: format!("sa@{PROJECT}.iam.gserviceaccount.com"),
                key: format!("pass-{LONG_NAME_PAD}-{i:03}"),
                valid_after: Some(fresh.clone()),
            });
        }
        snap.keys.push(ServiceAccountKey {
            account: format!("sa@{PROJECT}.iam.gserviceaccount.com"),
            key: "late-fail".to_owned(),
            valid_after: Some(stale),
        });
        snap.keys.push(ServiceAccountKey {
            account: format!("sa@{PROJECT}.iam.gserviceaccount.com"),
            key: "late-unknown".to_owned(),
            valid_after: None,
        });
        snap.key_gaps.push(SourceError::PermissionDenied);

        let res = evaluate_rule(rules::KEYS_ROTATED, &snap, &Parameters::default(), &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "key-late-fail" && o.label == "Key not rotated")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "key-late-unknown" && o.label == "Key age unknown")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "not-read-0" && o.label == "Not read")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #3: BUCKET_NOT_PUBLIC (260 wide intentionally public buckets before late failing public bucket + policy gap)
    {
        let mut snap = empty_snapshot();
        let mut params = Parameters::default();
        let public_policy = json!({
            "bindings": [{ "role": "roles/storage.objectViewer", "members": ["allUsers"] }]
        });
        for i in 0..260 {
            let name = format!("intended-public-bucket-padding-segment-0123456789abcde-{i:03}");
            params.intentionally_public_buckets.push(name.clone());
            snap.buckets.items.push(json!({ "name": name }));
            snap.bucket_policies.push(BucketPolicy {
                bucket: name,
                policy: Ok(public_policy.clone()),
            });
        }
        snap.buckets
            .items
            .push(json!({ "name": "late-unintended-public" }));
        snap.bucket_policies.push(BucketPolicy {
            bucket: "late-unintended-public".to_owned(),
            policy: Ok(public_policy),
        });
        snap.buckets
            .items
            .push(json!({ "name": "late-unreadable-policy" }));
        snap.bucket_policies.push(BucketPolicy {
            bucket: "late-unreadable-policy".to_owned(),
            policy: Err(SourceError::PermissionDenied),
        });

        let res = evaluate_rule(rules::BUCKET_NOT_PUBLIC, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "bucket-late-unintended-public" && o.label == "Public bucket")
        );
        assert!(res.observations().iter().any(
            |o| o.key == "bucket-late-unreadable-policy" && o.label == "Bucket policy not read"
        ));
        record_verified_rule(&mut verified_rules, &res);
    }

    // #16 & #17: VM_OS_VERSION_AND_EOL & VM_OS_RELEASE_CURRENCY (220 wide supported/current VMs + late EOL/older VM + missing inventory gap + listing gap)
    {
        const SUPPORTED_VMS: usize = 220;
        let mut snap = empty_snapshot();
        for i in 0..SUPPORTED_VMS {
            let id = format!("{}", 1000 + i);
            snap.compute_instances.items.push(json!({
                "id": id,
                "name": format!("supported-vm-padding-segment-0123456789abcdef-{i:03}"),
                "status": "RUNNING",
                "zone": format!("projects/{PROJECT}/zones/{ZONE}")
            }));
            snap.osconfig_inventories.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/{}/inventory", 1000 + i),
                "osInfo": { "shortName": "ubuntu", "version": "24.04" },
                "items": {}
            }));
        }
        // Late EOL / older VM (index SUPPORTED_VMS)
        snap.compute_instances.items.push(json!({
            "id": "9990",
            "name": "late-eol-vm",
            "status": "RUNNING",
            "zone": format!("projects/{PROJECT}/zones/{ZONE}")
        }));
        snap.osconfig_inventories.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/9990/inventory"),
            "osInfo": { "shortName": "ubuntu", "version": "20.04" },
            "items": {}
        }));
        // Late VM missing inventory (index SUPPORTED_VMS + 1)
        snap.compute_instances.items.push(json!({
            "id": "9991",
            "name": "late-missing-inv-vm",
            "status": "RUNNING",
            "zone": format!("projects/{PROJECT}/zones/{ZONE}")
        }));
        snap.compute_instances
            .gaps
            .push(SourceError::PartialListing);

        let (eol_res, cur_res) = evaluate_rule_pair(
            rules::VM_OS_VERSION_AND_EOL,
            rules::VM_OS_RELEASE_CURRENCY,
            &snap,
            &Parameters::default(),
            &e8,
        );
        let unsupported_key = format!("unsupported-os-{SUPPORTED_VMS}");
        let outdated_key = format!("outdated-os-{SUPPORTED_VMS}");
        let missing_inv_key = format!("missing-os-inventory-{}", SUPPORTED_VMS + 1);
        assert_fits_and_replays(&eol_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&eol_res), 1);
        assert!(
            eol_res
                .observations()
                .iter()
                .any(|o| o.key == unsupported_key && o.label == "Unsupported OS release")
        );
        assert!(
            eol_res
                .observations()
                .iter()
                .any(|o| o.key == missing_inv_key && o.label == "OS inventory missing")
        );
        assert!(
            eol_res
                .observations()
                .iter()
                .any(|o| o.key == "not-read-0" && o.label == "Not read")
        );
        record_verified_rule(&mut verified_rules, &eol_res);

        assert_fits_and_replays(&cur_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&cur_res), 1);
        assert!(
            cur_res
                .observations()
                .iter()
                .any(|o| o.key == outdated_key && o.label == "Older OS release")
        );
        assert!(
            cur_res
                .observations()
                .iter()
                .any(|o| o.key == missing_inv_key && o.label == "OS inventory missing")
        );
        assert!(
            cur_res
                .observations()
                .iter()
                .any(|o| o.key == "not-read-0" && o.label == "Not read")
        );
        record_verified_rule(&mut verified_rules, &cur_res);
    }

    // #24: UNSUPPORTED_ONLINE_SERVICE_RUNTIMES (220 wide supported functions + late unreadable runtime + late EOL GKE + listing gap)
    {
        const SUPPORTED_FNS: usize = 220;
        let mut snap = empty_snapshot();
        for i in 0..SUPPORTED_FNS {
            snap.cloud_functions.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/fn-{LONG_NAME_PAD}-{i:03}"),
                "state": "ACTIVE",
                "buildConfig": { "runtime": "python312" }
            }));
        }
        snap.cloud_functions.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/fn-unreadable"),
            "state": "ACTIVE",
            "buildConfig": {}
        }));
        snap.cloud_functions.gaps.push(SourceError::PartialListing);
        snap.gke_clusters.items.push(json!({
            "name": "late-eol-gke",
            "currentMasterVersion": "1.32.2-gke.100"
        }));

        let res = evaluate_rule(
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
            &snap,
            &Parameters::default(),
            &e8,
        );
        let missing_fn_key = format!("cf-missing-{SUPPORTED_FNS}");
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(
            |o| o.key == "gke-unsupported-0" && o.label == "Unsupported online service runtime"
        ));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == missing_fn_key && o.label == "Runtime unreadable")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "not-read-0" && o.label == "Not read")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #25: AUDIT_LOGS_DATA_ACCESS (220 clean inherited folder auditConfigs + late exemption + late unreadable folder)
    {
        let mut snap = empty_snapshot();
        let valid_audit = json!({
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [
                    { "logType": "ADMIN_READ" },
                    { "logType": "DATA_READ" },
                    { "logType": "DATA_WRITE" }
                ]
            }]
        });
        snap.iam_policy = Ok(valid_audit.clone());
        let mut inherited = Vec::new();
        for i in 0..220 {
            inherited.push(InheritedPolicy {
                resource: format!(
                    "folders/1000000000000000000000000000000000000000000000000000000000000000000000000000{}",
                    1000 + i
                ),
                policy: Ok(valid_audit.clone()),
            });
        }
        inherited.push(InheritedPolicy {
            resource: "folders/9998".to_owned(),
            policy: Ok(json!({
                "auditConfigs": [{
                    "service": "allServices",
                    "auditLogConfigs": [{
                        "logType": "DATA_READ",
                        "exemptedMembers": ["user:late-exempt@northwind.example"]
                    }]
                }]
            })),
        });
        inherited.push(InheritedPolicy {
            resource: "folders/9999".to_owned(),
            policy: Err(SourceError::PermissionDenied),
        });
        snap.inherited_policies = Some(inherited);

        let res = evaluate_rule(
            rules::AUDIT_LOGS_DATA_ACCESS,
            &snap,
            &Parameters::default(),
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Audit log exemption")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Inherited allow policy not read")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #27: FW_NO_PUBLIC_ALL_PORTS (250 wide exempt firewall rules + late open firewall rule + unreachable gap)
    {
        let mut snap = empty_snapshot();
        let mut params = Parameters::default();
        for i in 0..250 {
            let name = format!("exempt-fw-padding-segment-0123456789abcdefghij-{i:03}");
            params.exempt_firewall_rules.push(name.clone());
            snap.firewalls.items.push(json!({
                "name": name,
                "network": format!("projects/{PROJECT}/global/networks/prod"),
                "direction": "INGRESS",
                "disabled": false,
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{ "IPProtocol": "tcp", "ports": ["8080"] }]
            }));
        }
        snap.firewalls.items.push(json!({
            "name": "late-open-fw",
            "network": format!("projects/{PROJECT}/global/networks/prod"),
            "direction": "INGRESS",
            "disabled": false,
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["8080"] }]
        }));
        snap.firewalls
            .unreachable
            .push("regions/europe-west1".to_owned());

        let res = evaluate_rule(rules::FW_NO_PUBLIC_ALL_PORTS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Open firewall rule" && o.key.contains("late-open-fw"))
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Firewall listing incomplete")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #28: RUN_NO_PUBLIC_INVOKER (240 wide private services + late public service + late unreadable policy + unreachable location)
    {
        let mut snap = empty_snapshot();
        for i in 0..240 {
            let name = format!(
                "projects/{PROJECT}/locations/{LOCATION}/services/svc-padding-segment-0123456789abcdefghijklm-{i:03}"
            );
            snap.cloud_run_services.items.push(json!({
                "name": name,
                "ingress": "INGRESS_TRAFFIC_ALL"
            }));
            snap.cloud_run_service_policies.push(ResourcePolicy {
                resource: name,
                policy: Ok(json!({ "bindings": [] })),
            });
        }
        let late_pub = format!("projects/{PROJECT}/locations/{LOCATION}/services/late-public");
        snap.cloud_run_services.items.push(json!({
            "name": late_pub,
            "ingress": "INGRESS_TRAFFIC_ALL"
        }));
        snap.cloud_run_service_policies.push(ResourcePolicy {
            resource: late_pub,
            policy: Ok(json!({
                "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
            })),
        });
        let late_gap = format!("projects/{PROJECT}/locations/{LOCATION}/services/late-gap");
        snap.cloud_run_services.items.push(json!({
            "name": late_gap,
            "ingress": "INGRESS_TRAFFIC_ALL"
        }));
        snap.cloud_run_service_policies.push(ResourcePolicy {
            resource: late_gap,
            policy: Err(SourceError::PermissionDenied),
        });
        snap.cloud_run_locations
            .unreachable
            .push("regions/us-west4".to_owned());

        let res = evaluate_rule(
            rules::RUN_NO_PUBLIC_INVOKER,
            &snap,
            &Parameters::default(),
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Public Cloud Run service")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud Run service policy not read")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud Run locations unreachable")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #29: FUNCTIONS_NO_PUBLIC_INVOKER (240 wide private v2 functions + late public function + late unreadable policy + unreachable location)
    {
        let mut snap = empty_snapshot();
        for i in 0..240 {
            let name = format!(
                "projects/{PROJECT}/locations/{LOCATION}/functions/fn-padding-segment-0123456789abcdefghijklm-{i:03}"
            );
            let svc = format!(
                "projects/{PROJECT}/locations/{LOCATION}/services/fn-padding-segment-0123456789abcdefghijklm-{i:03}"
            );
            snap.cloud_functions.items.push(json!({
                "name": name,
                "environment": "GEN_2",
                "serviceConfig": { "service": svc, "ingressSettings": "ALLOW_ALL" }
            }));
            snap.cloud_function_policies.push(ResourcePolicy {
                resource: name.clone(),
                policy: Ok(json!({ "bindings": [] })),
            });
            snap.cloud_function_backing_services
                .push(BackingCloudRunService {
                    function: name,
                    service_name: svc,
                    service: Ok(json!({ "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY" })),
                    policy: Ok(json!({ "bindings": [] })),
                });
        }
        // Sort after `fn-349` in BTreeSet<String> emission order.
        let late_pub = format!("projects/{PROJECT}/locations/{LOCATION}/functions/zzz-public");
        let late_pub_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/zzz-public");
        snap.cloud_functions.items.push(json!({
            "name": late_pub,
            "environment": "GEN_2",
            "serviceConfig": { "service": late_pub_svc, "ingressSettings": "ALLOW_ALL" }
        }));
        snap.cloud_function_policies.push(ResourcePolicy {
            resource: late_pub.clone(),
            policy: Ok(json!({
                "bindings": [{ "role": "roles/cloudfunctions.invoker", "members": ["allUsers"] }]
            })),
        });
        snap.cloud_function_backing_services
            .push(BackingCloudRunService {
                function: late_pub,
                service_name: late_pub_svc,
                service: Ok(json!({ "ingress": "INGRESS_TRAFFIC_ALL" })),
                policy: Ok(json!({ "bindings": [] })),
            });
        let late_gap = format!("projects/{PROJECT}/locations/{LOCATION}/functions/zzz-gap");
        let late_gap_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/zzz-gap");
        snap.cloud_functions.items.push(json!({
            "name": late_gap,
            "environment": "GEN_2",
            "serviceConfig": { "service": late_gap_svc, "ingressSettings": "ALLOW_ALL" }
        }));
        snap.cloud_function_policies.push(ResourcePolicy {
            resource: late_gap.clone(),
            policy: Err(SourceError::PermissionDenied),
        });
        snap.cloud_function_backing_services
            .push(BackingCloudRunService {
                function: late_gap,
                service_name: late_gap_svc,
                service: Ok(json!({ "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY" })),
                policy: Ok(json!({ "bindings": [] })),
            });
        snap.cloud_functions
            .unreachable
            .push("locations/europe-north1".to_owned());

        let res = evaluate_rule(
            rules::FUNCTIONS_NO_PUBLIC_INVOKER,
            &snap,
            &Parameters::default(),
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Public Cloud Function")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud Function policy not read")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud Functions v2 location unreachable")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #30: SQL_AUTOMATED_BACKUPS (240 wide enabled instances + late disabled instance + unreachable gap)
    {
        let mut snap = empty_snapshot();
        for i in 0..240 {
            snap.sql_instances.items.push(json!({
                "name": format!("sql-ok-{LONG_NAME_PAD}-{i:03}"),
                "settings": { "backupConfiguration": { "enabled": true, "startTime": "03:00" } }
            }));
        }
        snap.sql_instances.items.push(json!({
            "name": "sql-late-disabled",
            "settings": { "backupConfiguration": { "enabled": false } }
        }));
        snap.sql_instances
            .unreachable
            .push("regions/asia-south1".to_owned());

        let res = evaluate_rule(
            rules::SQL_AUTOMATED_BACKUPS,
            &snap,
            &Parameters::default(),
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Automated backups off")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud SQL listing incomplete")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    assert_eq!(verified_rules.len(), 10);
    verified_rules
}

fn group_a_verified_rules() -> &'static BTreeSet<&'static str> {
    static VERIFIED: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    VERIFIED.get_or_init(run_group_a_large_population_rules)
}

#[test]
fn large_population_rules_with_passing_rows_retain_late_failures_and_gaps() {
    assert_eq!(group_a_verified_rules().len(), 10);
}

fn run_group_b_part1_large_population_rules() -> BTreeSet<&'static str> {
    let now = run_time();
    let e8 = full_e8_settings();
    let params = Parameters::default();
    let mut verified_rules = BTreeSet::new();

    // #1: BASIC_ROLES
    {
        let mut snap = empty_snapshot();
        let members: Vec<String> = (0..220)
            .map(|i| format!("user:member-{LONG_NAME_PAD}-{i:03}@northwind.example"))
            .collect();
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/owner", "members": members }]
        }));
        snap.inherited_policies = Some(vec![InheritedPolicy {
            resource: "folders/77".to_owned(),
            policy: Err(SourceError::PermissionDenied),
        }]);
        let res = evaluate_rule(rules::BASIC_ROLES, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Basic role granted")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #4: BUCKET_UNIFORM_ACCESS
    {
        let mut snap = empty_snapshot();
        for i in 0..260 {
            snap.buckets.items.push(json!({
                "name": format!("fine-grained-bucket-padding-segment-0123456789abcdef-{i:03}"),
                "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": false } }
            }));
        }
        snap.buckets.gaps.push(SourceError::PartialListing);
        let res = evaluate_rule(rules::BUCKET_UNIFORM_ACCESS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Fine-grained access")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #5: NO_DEFAULT_NETWORK (bounded: emits at most 1 default-network row + gaps even with 60 networks)
    {
        let mut snap = empty_snapshot();
        for i in 0..60 {
            snap.networks
                .items
                .push(json!({ "name": format!("custom-vpc-{i:03}") }));
        }
        snap.networks.items.push(json!({ "name": "default" }));
        snap.networks.gaps.push(SourceError::PartialListing);
        let res = evaluate_rule(rules::NO_DEFAULT_NETWORK, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 0);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Default network")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #6 & #7: NO_PUBLIC_SSH & NO_PUBLIC_RDP
    {
        let mut snap = empty_snapshot();
        for i in 0..250 {
            snap.firewalls.items.push(json!({
                "name": format!("open-admin-padding-segment-0123456789abcdefghij-{i:03}"),
                "network": format!("projects/{PROJECT}/global/networks/prod"),
                "direction": "INGRESS",
                "disabled": false,
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{ "IPProtocol": "tcp", "ports": ["22", "3389"] }]
            }));
        }
        snap.firewalls.gaps.push(SourceError::PartialListing);
        let (ssh_res, rdp_res) = evaluate_rule_pair(
            rules::NO_PUBLIC_SSH,
            rules::NO_PUBLIC_RDP,
            &snap,
            &params,
            &e8,
        );
        for res in [ssh_res, rdp_res] {
            assert_fits_and_replays(&res, Outcome::Failed);
            assert_eq!(count_omitted_rows(&res), 1);
            assert!(res.observations().iter().any(|o| o.label == "Not read"));
            assert!(
                res.observations()
                    .iter()
                    .any(|o| o.label == "Open to the internet")
            );
            record_verified_rule(&mut verified_rules, &res);
        }
    }

    // #8 & #9: SQL_NOT_OPEN & SQL_SSL_ENFORCED
    {
        let mut snap = empty_snapshot();
        for i in 0..230 {
            snap.sql_instances.items.push(json!({
                "name": format!("sql-exposed-{LONG_NAME_PAD}-{i:03}"),
                "settings": {
                    "ipConfiguration": {
                        "requireSsl": false,
                        "authorizedNetworks": [{ "value": "0.0.0.0/0" }]
                    }
                }
            }));
        }
        snap.sql_instances.gaps.push(SourceError::PartialListing);
        let (open_res, ssl_res) = evaluate_rule_pair(
            rules::SQL_NOT_OPEN,
            rules::SQL_SSL_ENFORCED,
            &snap,
            &params,
            &e8,
        );
        assert_fits_and_replays(&open_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&open_res), 1);
        assert!(
            open_res
                .observations()
                .iter()
                .any(|o| o.label == "Not read")
        );
        assert!(
            open_res
                .observations()
                .iter()
                .any(|o| o.label == "Open to any address")
        );
        record_verified_rule(&mut verified_rules, &open_res);

        assert_fits_and_replays(&ssl_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&ssl_res), 1);
        assert!(ssl_res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            ssl_res
                .observations()
                .iter()
                .any(|o| o.label == "Unencrypted connections allowed")
        );
        record_verified_rule(&mut verified_rules, &ssl_res);
    }

    // #10: BACKUPDR_VAULT_IAM_CONTROLS (220 wide unapproved principals + gap)
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        snap.backup_vaults.gaps.push(SourceError::PartialListing);
        let members: Vec<String> = (0..220)
            .map(|i| format!("user:unapproved-{LONG_NAME_PAD}-{i:03}@northwind.example"))
            .collect();
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
        }));
        let res = evaluate_rule(rules::BACKUPDR_VAULT_IAM_CONTROLS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Unapproved backup principal")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #11: VM_OS_VULNERABILITY_REMEDIATION_SLA (1 VM with 220 wide overdue CRITICAL CVEs + gap)
    {
        let mut snap = empty_snapshot();
        let old = (now - Duration::days(10)).to_rfc3339();
        snap.compute_instances.items.push(json!({
            "id": "5001",
            "name": "vuln-vm-0",
            "status": "RUNNING",
            "zone": format!("projects/{PROJECT}/zones/{ZONE}")
        }));
        let vulns: Vec<Value> = (0..220)
            .map(|i| {
                json!({
                    "details": { "cve": format!("CVE-2026-{LONG_NAME_PAD}-{i:04}"), "severity": "CRITICAL" },
                    "createTime": old,
                    "items": [{ "availableInventoryItemId": "pkg-fix" }]
                })
            })
            .collect();
        snap.osconfig_vuln_reports.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/5001/vulnerabilityReport"),
            "updateTime": now.to_rfc3339(),
            "vulnerabilities": vulns
        }));
        snap.osconfig_vuln_reports
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(
            rules::VM_OS_VULNERABILITY_REMEDIATION_SLA,
            &snap,
            &params,
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Overdue OS vulnerability")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #12: VULNERABILITY_SCANNING_CADENCE (240 wide internet-facing VMs with stale scan reports + gap)
    {
        let mut snap = empty_snapshot();
        let stale = (now - Duration::days(5)).to_rfc3339();
        for i in 0..240 {
            let id = format!("{}", 6000 + i);
            snap.compute_instances.items.push(json!({
                "id": id,
                "name": format!("web-vm-padding-segment-0123456789abcdefghijklm-{i:03}"),
                "status": "RUNNING",
                "zone": format!("projects/{PROJECT}/zones/{ZONE}"),
                "networkInterfaces": [{ "accessConfigs": [{ "natIP": "34.1.2.3" }] }]
            }));
            snap.osconfig_vuln_reports.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/{}/vulnerabilityReport", 6000 + i),
                "updateTime": stale,
                "vulnerabilities": []
            }));
        }
        snap.compute_instances
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(rules::VULNERABILITY_SCANNING_CADENCE, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Stale VM vulnerability scan")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #13: SCC_VULNERABILITY_SLA (220 wide overdue fixable CRITICAL SCC findings + gap)
    {
        let mut snap = empty_snapshot();
        let old = (now - Duration::days(10)).to_rfc3339();
        for i in 0..220 {
            snap.scc_findings.items.push(json!({
                "finding": {
                    "name": format!("organizations/1234/sources/1/findings/f-{i:03}"),
                    "state": "ACTIVE",
                    "findingClass": "VULNERABILITY",
                    "severity": "CRITICAL",
                    "createTime": old,
                    "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/s-{LONG_NAME_PAD}-{i:03}"),
                    "vulnerability": { "cve": { "id": format!("CVE-2026-{LONG_NAME_PAD}-{i:04}"), "upstreamFixAvailable": true } }
                },
                "resource": { "type": "run.googleapis.com/Service" }
            }));
        }
        snap.scc_findings.gaps.push(SourceError::PartialListing);
        let res = evaluate_rule(rules::SCC_VULNERABILITY_SLA, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Overdue SCC vulnerability")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    assert_eq!(verified_rules.len(), 11);
    verified_rules
}

fn run_group_b_part2_large_population_rules() -> BTreeSet<&'static str> {
    let now = run_time();
    let e8 = full_e8_settings();
    let params = Parameters::default();
    let mut verified_rules = BTreeSet::new();

    // #14: OSCONFIG_APP_CONTROL_POLICIES (240 wide running VMs missing app-control policy report + gap)
    {
        let mut snap = empty_snapshot();
        snap.osconfig_policy_assignments.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control"),
            "osPolicies": [{ "id": "wdac", "mode": "ENFORCEMENT" }]
        }));
        for i in 0..240 {
            snap.compute_instances.items.push(json!({
                "id": format!("{}", 7000 + i),
                "name": format!("app-vm-padding-segment-0123456789abcdefghijklm-{i:03}"),
                "status": "RUNNING",
                "zone": format!("projects/{PROJECT}/zones/{ZONE}")
            }));
        }
        snap.compute_instances
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(rules::OSCONFIG_APP_CONTROL_POLICIES, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "VM missing application control policy")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #15: OSCONFIG_WINDOWS_INVENTORY (Windows VM with 220 wide legacy IE11 package entries + gap)
    {
        let mut snap = empty_snapshot();
        snap.compute_instances.items.push(json!({
            "id": "8001",
            "name": "win-legacy-vm",
            "status": "RUNNING",
            "zone": format!("projects/{PROJECT}/zones/{ZONE}")
        }));
        let mut items = serde_json::Map::new();
        for i in 0..220 {
            items.insert(
                format!("pkg-{i:03}"),
                json!({
                    "installedPackage": {
                        "windowsApplication": {
                            "displayName": format!("Internet Explorer 11 Instance {LONG_NAME_PAD} {i:03}"),
                            "displayVersion": "11.0.9600"
                        }
                    }
                }),
            );
        }
        snap.osconfig_inventories.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/8001/inventory"),
            "osInfo": { "shortName": "windows", "version": "2022" },
            "items": Value::Object(items)
        }));
        snap.osconfig_inventories
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(rules::OSCONFIG_WINDOWS_INVENTORY, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Internet Explorer 11 installed")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #18: BACKUPDR_PLAN_COVERAGE_AND_JOBS (220 wide failed backup associations + gap)
    {
        let mut snap = empty_snapshot();
        let plan_name = format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-plan");
        snap.backup_plans.items.push(json!({
            "name": plan_name,
            "state": "ACTIVE",
            "backupRules": [{ "ruleId": "daily", "backupRetentionDays": 30 }]
        }));
        for i in 0..220 {
            snap.backup_plan_associations.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupPlanAssociations/assoc-{LONG_NAME_PAD}-{i:03}"),
                "state": "ACTIVE",
                "backupPlan": plan_name,
                "rulesConfigInfo": [{ "ruleId": "daily", "lastBackupState": "FAILED" }]
            }));
        }
        snap.backup_plan_associations
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Backup job failed")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #19: BACKUPDR_RESTORE_OPERATIONS (220 wide failed restore operations within interval + gap)
    {
        let mut snap = empty_snapshot();
        let recent = (now - Duration::days(5)).to_rfc3339();
        for i in 0..220 {
            snap.backup_operations.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/operations/restore-op-{LONG_NAME_PAD}-{i:03}"),
                "done": true,
                "error": { "code": 13, "message": "internal" },
                "metadata": { "verb": "restore", "endTime": recent }
            }));
        }
        snap.backup_operations
            .gaps
            .push(SourceError::PartialListing);
        let res = evaluate_rule(rules::BACKUPDR_RESTORE_OPERATIONS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Restore operation failed")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #20 & #21: BACKUPDR_VAULT_IMMUTABILITY_LOCK & BACKUPDR_VAULT_SECURITY_AND_RESILIENCE (220 wide failing vaults + gap)
    {
        let mut snap = empty_snapshot();
        for i in 0..220 {
            snap.backup_vaults.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/vault-{LONG_NAME_PAD}-{i:03}"),
                "state": "ACTIVE",
                "accessRestriction": "UNRESTRICTED",
                "backupMinimumEnforcedRetentionDuration": "86400s",
                "encryptionConfig": {
                    "kmsKeyName": format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/r/cryptoKeys/k")
                }
            }));
        }
        snap.backup_vaults.gaps.push(SourceError::PartialListing);

        let (lock_res, sec_res) = evaluate_rule_pair(
            rules::BACKUPDR_VAULT_IMMUTABILITY_LOCK,
            rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
            &snap,
            &params,
            &e8,
        );
        assert_fits_and_replays(&lock_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&lock_res), 1);
        assert!(
            lock_res
                .observations()
                .iter()
                .any(|o| o.label == "Not read")
        );
        assert!(
            lock_res
                .observations()
                .iter()
                .any(|o| o.label == "BackupVault lock not set"
                    || o.label == "Enforced retention below minimum")
        );
        record_verified_rule(&mut verified_rules, &lock_res);

        assert_fits_and_replays(&sec_res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&sec_res), 1);
        assert!(sec_res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            sec_res
                .observations()
                .iter()
                .any(|o| o.label == "Unrestricted BackupVault")
        );
        record_verified_rule(&mut verified_rules, &sec_res);
    }

    // #22: CLOUD_LOGGING_APP_CONTROL_EVENTS (disabled sink -> Failed + 320 invalid-timestamp entries exceeding 64 KiB)
    {
        let mut snap = empty_snapshot();
        snap.logging_sinks.items.push(json!({
            "name": "disabled-sink",
            "disabled": true
        }));
        for i in 0..320 {
            snap.logging_app_control_entries.items.push(json!({
                "insertId": format!("entry-{i:03}"),
                "timestamp": "not-a-valid-rfc3339-timestamp"
            }));
        }
        let res = evaluate_rule(rules::CLOUD_LOGGING_APP_CONTROL_EVENTS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Log entry timestamp unreadable")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #23: STORAGE_BUCKET_LOCK_IMMUTABILITY (250 designated backup buckets missing retentionPolicy + listing gap)
    {
        let mut snap = empty_snapshot();
        let names: Vec<String> = (0..250).map(|i| format!("b{i:03}")).collect();
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        for name in &names {
            snap.buckets.items.push(json!({ "name": name }));
        }
        snap.buckets.gaps.push(SourceError::PartialListing);
        let bucket_e8 = e8.clone().with_backup_buckets(&name_refs);

        let res = evaluate_rule(
            rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
            &snap,
            &params,
            &bucket_e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "No bucket retention policy")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #26: IAM_SA_NO_ADMIN_ROLES (220 wide user-managed service accounts holding roles/owner + unreachable listing gap)
    {
        let mut snap = empty_snapshot();
        let members: Vec<String> = (0..220)
            .map(|i| {
                format!(
                    "serviceAccount:sa-{LONG_NAME_PAD}-{i:03}@{PROJECT}.iam.gserviceaccount.com"
                )
            })
            .collect();
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/owner", "members": members }]
        }));
        snap.inherited_policies = Some(Vec::new());
        snap.service_accounts.unreachable.push("partial".to_owned());
        let res = evaluate_rule(rules::IAM_SA_NO_ADMIN_ROLES, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Service accounts listing incomplete")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Service account holds admin role")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #31: KMS_KEY_NOT_PUBLIC (220 wide public KMS key rings + unreachable locations gap)
    {
        let mut snap = empty_snapshot();
        let public_policy = json!({
            "bindings": [{ "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter", "members": ["allUsers"] }]
        });
        for i in 0..220 {
            let name =
                format!("projects/{PROJECT}/locations/global/keyRings/ring-{LONG_NAME_PAD}-{i:03}");
            snap.kms_key_rings.items.push(json!({ "name": name }));
            snap.kms_key_ring_policies.push(ResourcePolicy {
                resource: name,
                policy: Ok(public_policy.clone()),
            });
        }
        snap.kms_locations
            .unreachable
            .push("locations/europe-west1".to_owned());
        let res = evaluate_rule(rules::KMS_KEY_NOT_PUBLIC, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Cloud KMS locations unreachable")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Public KMS key ring")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #32: BQ_DATASET_NOT_PUBLIC (220 wide public BigQuery datasets + BigQuery permission gap)
    {
        let mut snap = empty_snapshot();
        for i in 0..220 {
            snap.bq_datasets.items.push(json!({
                "datasetReference": {
                    "datasetId": format!(
                        "dataset_{i:03}_export_trim_padding_identifier_segment_0123456789abcdef0123456789abcdef"
                    )
                }
            }));
            snap.bq_dataset_details.push(BigQueryDataset {
                listing_index: i,
                project_id: Some(PROJECT.to_owned()),
                dataset: Ok(json!({
                    "access": [{ "role": "READER", "specialGroup": "allUsers" }]
                })),
            });
        }
        snap.bq_datasets.gaps.push(SourceError::PermissionDenied);
        let res = evaluate_rule(rules::BQ_DATASET_NOT_PUBLIC, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "BigQuery permission missing")
        );
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Public BigQuery dataset")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    assert_eq!(verified_rules.len(), 11);
    verified_rules
}

fn group_b_part1_verified_rules() -> &'static BTreeSet<&'static str> {
    static VERIFIED: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    VERIFIED.get_or_init(run_group_b_part1_large_population_rules)
}

fn group_b_part2_verified_rules() -> &'static BTreeSet<&'static str> {
    static VERIFIED: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    VERIFIED.get_or_init(run_group_b_part2_large_population_rules)
}

#[test]
fn large_population_failure_only_and_bounded_rules_fit_retain_gaps_and_replay() {
    assert_eq!(group_b_part1_verified_rules().len(), 11);
}

#[test]
fn large_population_failure_only_and_bounded_rules_part2_fit_retain_gaps_and_replay() {
    assert_eq!(group_b_part2_verified_rules().len(), 11);
}

fn run_group_c_security_operations_rules() -> BTreeSet<&'static str> {
    let e8 = full_e8_settings();
    let params = Parameters::default();
    let mut verified_rules = BTreeSet::new();

    // #33: ESSENTIAL_CONTACTS_SECURITY (400 wide invalid security contacts + pagination gap)
    {
        let mut snap = empty_snapshot();
        snap.project.number = Some("415104041262".to_owned());
        for i in 0..400 {
            snap.essential_contacts.items.push(json!({
                "name": format!("organizations/1234/contacts/{i}"),
                "email": format!("security-{LONG_NAME_PAD}-{i:03}@northwind.example"),
                "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL"],
                "validationState": "INVALID"
            }));
        }
        snap.essential_contacts
            .gaps
            .push(SourceError::PaginationGap);
        let res = evaluate_rule(rules::ESSENTIAL_CONTACTS_SECURITY, &snap, &params, &e8);
        // An unread page may hold a valid contact, so many invalid ones never fail on their own.
        assert_fits_and_replays(&res, Outcome::InsufficientEvidence);
        assert_eq!(count_omitted_rows(&res), 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Security contact not valid")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #34: SCC_THREAT_DETECTION_ENABLED (bounded: one row per listed service plus a VM count,
    // however many VMs run)
    {
        let mut snap = empty_snapshot();
        snap.scc_services.items.push(json!({
            "name": "projects/415104041262/locations/global/securityCenterServices/event-threat-detection",
            "effectiveEnablementState": "DISABLED"
        }));
        for i in 0..400 {
            snap.compute_instances.items.push(json!({
                "name": format!("vm-{LONG_NAME_PAD}-{i:03}"),
                "status": "RUNNING",
                "networkInterfaces": [{ "accessConfigs": [{ "natIP": "203.0.113.10" }] }]
            }));
        }
        snap.scc_services.gaps.push(SourceError::PaginationGap);
        let res = evaluate_rule(rules::SCC_THREAT_DETECTION_ENABLED, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 0);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Threat detection off")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #35: SCC_THREAT_FINDINGS_TRIAGED (400 overdue threat findings with long names + gap)
    {
        let mut snap = empty_snapshot();
        snap.scc_services.items.push(json!({
            "name": "projects/415104041262/locations/global/securityCenterServices/event-threat-detection",
            "effectiveEnablementState": "ENABLED"
        }));
        let created = (run_time() - chrono::Duration::days(30)).to_rfc3339();
        for i in 0..400 {
            snap.scc_threat_findings.items.push(json!({
                "finding": {
                    "name": format!("projects/{PROJECT}/sources/1/locations/global/findings/{LONG_NAME_PAD}-{i:03}"),
                    "category": "Execution: Suspicious Process",
                    "severity": "HIGH",
                    "state": "ACTIVE",
                    "mute": "UNMUTED",
                    "findingClass": "THREAT",
                    "resourceName": format!("//compute.googleapis.com/projects/{PROJECT}/zones/{LOCATION}-a/instances/vm-{LONG_NAME_PAD}-{i:03}"),
                    "createTime": created
                }
            }));
        }
        snap.scc_threat_findings
            .gaps
            .push(SourceError::PaginationGap);
        let res = evaluate_rule(rules::SCC_THREAT_FINDINGS_TRIAGED, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert!(count_omitted_rows(&res) >= 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Overdue threat finding")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #36: LOGGING_SINKS_AND_ALERTS (400 disabled central sinks and 60 disabled required alert
    // policies with long names, plus an alert-policy listing gap)
    {
        const DESTINATION: &str =
            "pubsub.googleapis.com/projects/northwind-sec/topics/siem-central-feed";
        let alert_names: Vec<String> = (0..60)
            .map(|i| format!("alert-{LONG_NAME_PAD}-{i:03}"))
            .collect();
        let alert_refs: Vec<&str> = alert_names.iter().map(String::as_str).collect();
        let e8 = full_e8_settings()
            .with_siem_sink_destinations(&[DESTINATION])
            .with_log_alert_policies(&alert_refs);
        let mut snap = empty_snapshot();
        for i in 0..400 {
            snap.logging_sinks.items.push(json!({
                "name": format!("projects/{PROJECT}/sinks/sink-{LONG_NAME_PAD}-{i:03}"),
                "destination": DESTINATION,
                "disabled": true
            }));
        }
        for name in &alert_names {
            snap.alert_policies.items.push(json!({
                "name": format!("projects/{PROJECT}/alertPolicies/{name}"),
                "displayName": name,
                "enabled": false,
                "conditions": [{ "conditionMatchedLog": { "filter": "logName:\"syslog\"" } }],
                "notificationChannels": [format!("projects/{PROJECT}/notificationChannels/9")]
            }));
        }
        snap.compute_instances.items.push(json!({
            "name": "vm-1",
            "status": "RUNNING"
        }));
        snap.alert_policies.gaps.push(SourceError::PaginationGap);
        let res = evaluate_rule(rules::LOGGING_SINKS_AND_ALERTS, &snap, &params, &e8);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert!(count_omitted_rows(&res) >= 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Central log sink disabled")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    // #37: LOGGING_BUCKET_AND_SINK_IMMUTABILITY (300 unlocked log buckets, 300 sinks to unlocked
    // Cloud Storage buckets and 300 unapproved log administrators with long names, plus a
    // bucket listing gap)
    {
        let ids: Vec<String> = (0..300).map(|i| format!("logs-{i:03}")).collect();
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let e8 = full_e8_settings()
            .with_log_buckets(&id_refs)
            .with_min_log_retention_days(365)
            .with_approved_log_admins(&["group:log-admins@northwind.example"]);
        let mut snap = empty_snapshot();
        for id in &ids {
            snap.log_buckets.items.push(json!({
                "name": format!("projects/{PROJECT}/locations/global/buckets/{id}"),
                "lifecycleState": "ACTIVE",
                "locked": false,
                "retentionDays": 30
            }));
        }
        snap.log_buckets.gaps.push(SourceError::PaginationGap);
        let mut members = Vec::new();
        for i in 0..300 {
            let bucket = format!("archive-{i:03}-{}", &LONG_NAME_PAD[..40]);
            snap.logging_sinks.items.push(json!({
                "name": format!("projects/{PROJECT}/sinks/sink-{i:03}"),
                "destination": format!("storage.googleapis.com/{bucket}")
            }));
            snap.buckets.items.push(json!({ "name": bucket }));
            members.push(format!(
                "user:admin-{i:03}@{LONG_NAME_PAD}.northwind.example"
            ));
        }
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/logging.admin", "members": members }]
        }));
        let res = evaluate_rule(
            rules::LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
            &snap,
            &params,
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::Failed);
        assert!(count_omitted_rows(&res) >= 1);
        assert!(res.observations().iter().any(|o| o.label == "Not read"));
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Log bucket not locked")
        );
        record_verified_rule(&mut verified_rules, &res);
    }

    assert_eq!(verified_rules.len(), 5);
    verified_rules
}

fn group_c_verified_rules() -> &'static BTreeSet<&'static str> {
    static VERIFIED: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    VERIFIED.get_or_init(run_group_c_security_operations_rules)
}

#[test]
fn security_operations_rules_fit_retain_gaps_and_replay() {
    assert_eq!(group_c_verified_rules().len(), 5);
}

#[test]
fn every_shipped_google_cloud_rule_is_covered_by_large_population_tests() {
    let group_a = group_a_verified_rules();
    let group_b1 = group_b_part1_verified_rules();
    let group_b2 = group_b_part2_verified_rules();
    let group_c = group_c_verified_rules();
    assert!(
        group_a.is_disjoint(group_b1)
            && group_a.is_disjoint(group_b2)
            && group_b1.is_disjoint(group_b2)
            && [group_a, group_b1, group_b2]
                .iter()
                .all(|group| group.is_disjoint(group_c)),
        "Group A, Group B and Group C large-population runners must cover disjoint rules"
    );
    let covered: BTreeSet<&str> = group_a
        .iter()
        .chain(group_b1)
        .chain(group_b2)
        .chain(group_c)
        .copied()
        .collect();
    let shipped: BTreeSet<&str> = RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(
        covered, shipped,
        "all shipped Google Cloud rules must be covered by Group A and Group B runners"
    );
}

#[test]
fn backupdr_vault_iam_2000_unapproved_principals_trims_judged_retains_gaps_and_rejects_tampering() {
    const UNAPPROVED_PRINCIPALS: usize = 600;
    let first_unapproved =
        format!("user:principal-0000@{LONG_NAME_PAD}.northwind-large-org.example");
    let mut snap = empty_snapshot();
    snap.backup_vaults.items.push(json!({
        "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
        "state": "ACTIVE",
        "accessRestriction": "WITHIN_ORGANIZATION"
    }));
    snap.backup_vaults.gaps.push(SourceError::PartialListing);
    let mut members: Vec<String> = (0..UNAPPROVED_PRINCIPALS)
        .map(|i| format!("user:principal-{i:04}@{LONG_NAME_PAD}.northwind-large-org.example"))
        .collect();
    members.push("group:backup-admins@northwind.example".to_owned());
    snap.iam_policy = Ok(json!({
        "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
    }));

    let e8 = full_e8_settings();
    let res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &snap,
        &Parameters::default(),
        &e8,
    );
    let bundle = assert_fits_and_replays(&res, Outcome::Failed);

    // Trimmed judged payload keeps approved principal + 1 unapproved principal and counts the
    // remaining omitted unapproved principals.
    let judged_data = &bundle.record["judged"]["data"];
    assert_eq!(
        judged_data["unapprovedOmitted"].as_u64(),
        Some((UNAPPROVED_PRINCIPALS - 1) as u64)
    );
    let kept_principals: Vec<&str> = judged_data["restrictedPrincipals"]
        .as_array()
        .expect("restrictedPrincipals must be an array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        kept_principals,
        vec![
            "group:backup-admins@northwind.example",
            first_unapproved.as_str(),
        ]
    );

    // Every gap observation + a non-empty prefix of failing observations + 1 summary row survive.
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "not-read-0" && o.label == "Not read")
    );
    assert!(
        res.observations()
            .iter()
            .any(|o| o.label == "Unapproved backup principal"),
        "non-empty prefix of failing observations must survive judged trimming"
    );
    assert_eq!(count_omitted_rows(&res), 1);

    // Direct helper check: keep_unapproved = 1 retains the shortest unapproved principal in sorted
    // order while counting omitted unapproved principals; keep_unapproved = 0 omits all unapproved
    // principals.
    let raw_judged = json!({
        "kind": "evaluated",
        "data": {
            "noActiveVaults": false,
            "hasUnrestrictedVault": false,
            "hasPublicBackupGrant": false,
            "restrictedPrincipals": [
                "group:backup-admins@northwind.example",
                "principalset://iam.googleapis.com/projects/123/pools/prod/app",
                "user:a@northwind.example",
                "user:b@northwind.example"
            ]
        }
    });
    let trimmed_one = essential_eight::trim_backupdr_vault_iam_judged(
        &raw_judged,
        Some(&e8.backupdr_vault_iam),
        1,
    )
    .expect("trimming with keep_unapproved = 1 must succeed");
    assert_eq!(trimmed_one["data"]["unapprovedOmitted"].as_u64(), Some(2));
    assert_eq!(
        trimmed_one["data"]["restrictedPrincipals"],
        json!([
            "group:backup-admins@northwind.example",
            "user:a@northwind.example"
        ])
    );
    let trimmed_zero = essential_eight::trim_backupdr_vault_iam_judged(
        &raw_judged,
        Some(&e8.backupdr_vault_iam),
        0,
    )
    .expect("trimming with keep_unapproved = 0 must succeed");
    assert_eq!(trimmed_zero["data"]["unapprovedOmitted"].as_u64(), Some(3));
    assert_eq!(
        trimmed_zero["data"]["restrictedPrincipals"],
        json!(["group:backup-admins@northwind.example"])
    );

    // Tampered record: unapprovedOmitted > 0 when allowlist is unset MUST be rejected by replay.
    let mut small_snap = empty_snapshot();
    small_snap.backup_vaults.items.push(json!({
        "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
        "state": "ACTIVE",
        "accessRestriction": "WITHIN_ORGANIZATION"
    }));
    small_snap.iam_policy = Ok(json!({
        "bindings": [{ "role": "roles/backupdr.admin", "members": ["user:someone@northwind.example"] }]
    }));
    let unset_res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &small_snap,
        &Parameters::default(),
        &EssentialEightSettings::defaults(),
    );
    let mut tampered_unset = assert_fits_and_replays(&unset_res, Outcome::InsufficientEvidence);
    tampered_unset.record["judged"]["data"]["unapprovedOmitted"] = json!(1);
    assert!(
        readdress_and_verify(tampered_unset, rules::BACKUPDR_VAULT_IAM_CONTROLS).is_err(),
        "tampered unapprovedOmitted > 0 with unset allowlist must be rejected"
    );

    // Tampered record: unapprovedOmitted > 0 with noActiveVaults = true MUST be rejected.
    let empty_vault_res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &empty_snapshot(),
        &Parameters::default(),
        &e8,
    );
    let mut tampered_no_vaults =
        assert_fits_and_replays(&empty_vault_res, Outcome::InsufficientEvidence);
    tampered_no_vaults.record["judged"]["data"]["unapprovedOmitted"] = json!(1);
    assert!(
        readdress_and_verify(tampered_no_vaults, rules::BACKUPDR_VAULT_IAM_CONTROLS).is_err(),
        "tampered unapprovedOmitted > 0 with noActiveVaults must be rejected"
    );

    // Tampered record: checked_add overflow in restrictedPrincipals.len() + unapprovedOmitted MUST be rejected
    // (tested on a small bundle well below MAX_BYTES so replay fails specifically on checked_add overflow).
    let mut small_fail_snap = empty_snapshot();
    small_fail_snap.backup_vaults.items.push(json!({
        "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
        "state": "ACTIVE",
        "accessRestriction": "WITHIN_ORGANIZATION"
    }));
    small_fail_snap.iam_policy = Ok(json!({
        "bindings": [{
            "role": "roles/backupdr.admin",
            "members": [
                "group:backup-admins@northwind.example",
                "user:extra@northwind.example"
            ]
        }]
    }));
    let small_fail_res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &small_fail_snap,
        &Parameters::default(),
        &e8,
    );
    let mut tampered_overflow = assert_fits_and_replays(&small_fail_res, Outcome::Failed);
    tampered_overflow.record["judged"]["data"]["unapprovedOmitted"] = json!(usize::MAX);
    assert!(
        readdress_and_verify(tampered_overflow, rules::BACKUPDR_VAULT_IAM_CONTROLS).is_err(),
        "overflowing restrictedPrincipals.len() + unapprovedOmitted must be rejected"
    );
}

#[test]
fn export_too_large_fallback_on_oversized_settings_and_unread_check_replays_cleanly() {
    // 1. Oversized settings (> 64 KiB) on a judged rule cannot fit even at keeping(0):
    //    must fall back to export_too_large with Settings::defaults(params),
    //    JudgedPayload::Unreadable, Outcome::InsufficientEvidence, and replay cleanly.
    let huge_buckets: Vec<String> = (0..1150)
        .map(|i| format!("oversized-backup-bucket-name-for-export-limit-padding-00-{i:04}"))
        .collect();
    let huge_bucket_refs: Vec<&str> = huge_buckets.iter().map(String::as_str).collect();
    let oversized_e8 = full_e8_settings().with_backup_buckets(&huge_bucket_refs);

    let snap = empty_snapshot();
    let res = evaluate_rule(
        rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
        &snap,
        &Parameters::default(),
        &oversized_e8,
    );
    assert_fits_and_replays(&res, Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "evidence-gap-export-size" && o.label == "Evidence gap"),
        "expected evidence-gap-export-size observation on export_too_large fallback"
    );

    // 2. Oversized settings with SettingNotSet + blocking_settings must preserve valid
    //    blocking_settings invariants and replay cleanly when falling back to defaults.
    let oversized_unset_retention =
        EssentialEightSettings::defaults().with_backup_buckets(&huge_bucket_refs);
    let unset_res = evaluate_rule(
        rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
        &snap,
        &Parameters::default(),
        &oversized_unset_retention,
    );
    assert_fits_and_replays(&unset_res, Outcome::InsufficientEvidence);
    assert!(
        unset_res
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-export-size" && o.label == "Evidence gap")
    );

    // 3. Oversized settings on `unread_with_settings` (`essential_eight::unread_check`) must also
    //    fall back to `Settings::defaults(params)`, fit MAX_WORKSPACE_ID, and replay cleanly.
    let now = run_time();
    let unread_results = rules::unread_with_settings(
        &project(),
        SourceError::Unavailable,
        &oversized_e8,
        now,
        now,
    );
    let unread_bucket = unread_results
        .iter()
        .find(|r| r.collection().rule.id == rules::STORAGE_BUCKET_LOCK_IMMUTABILITY.id)
        .expect("unread_with_settings must produce STORAGE_BUCKET_LOCK_IMMUTABILITY result");
    assert_fits_and_replays(unread_bucket, Outcome::InsufficientEvidence);
    let default_bucket_settings = EssentialEightSettings::defaults().storage_bucket_lock;
    assert_eq!(
        unread_bucket.settings(),
        default_bucket_settings.all(),
        "oversized settings on unread_with_settings must fall back to defaults"
    );

    // 4. Synthetic `export_too_large` fallback for a judged rule with SettingNotSet +
    //    invalid blocking_settings key filters out unknown keys so replay still succeeds.
    let invalid_blocking_eval = RuleEvaluation {
        evaluation: Evaluation {
            outcome: Outcome::InsufficientEvidence,
            coverage: Coverage::complete().and(true, CoverageReason::SettingNotSet),
            facts: Vec::new(),
        },
        settings: Some(oversized_e8.storage_bucket_lock.clone()),
        blocking_settings: vec!["nonexistent_key", "min_backup_retention_days"],
        judged: Some(essential_eight::unreadable_judged("oversized test")),
    };
    let synthetic = fit_check_result(
        &rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
        &project(),
        invalid_blocking_eval,
        now,
        now,
    );
    assert_fits_and_replays(&synthetic, Outcome::InsufficientEvidence);
    assert!(
        synthetic
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-export-size" && o.label == "Evidence gap"),
        "expected evidence-gap-export-size observation on synthetic export_too_large fallback"
    );
    assert_eq!(
        synthetic.blocking_settings(),
        &["min_backup_retention_days".to_owned()]
    );
}

#[test]
fn backupdr_vault_iam_120_long_wif_principals_trims_judged_and_retains_all_failures() {
    let mut snap = empty_snapshot();
    snap.backup_vaults.items.push(json!({
        "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
        "state": "ACTIVE",
        "accessRestriction": "WITHIN_ORGANIZATION"
    }));
    snap.inherited_policies = Some(Vec::new());
    let prefix = "principalSet://iam.googleapis.com/projects/123456789012/locations/global";
    let suffix = "workloadIdentityPools/prod-pool/attribute.repository/northwind-org/app";
    let members: Vec<String> = (0..120)
        .map(|i| format!("{prefix}/{suffix}-{i:03}"))
        .collect();
    snap.iam_policy = Ok(json!({
        "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
    }));

    let e8 = full_e8_settings();
    let res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &snap,
        &Parameters::default(),
        &e8,
    );
    let bundle = assert_fits_and_replays(&res, Outcome::Failed);
    let judged_data = &bundle.record["judged"]["data"];
    assert_eq!(count_label(&res, "Unapproved backup principal"), 120);
    assert_eq!(count_omitted_rows(&res), 0);
    assert_eq!(judged_data["unapprovedOmitted"].as_u64(), Some(119));
    assert_eq!(
        judged_data["restrictedPrincipals"],
        json!([format!("{prefix}/{suffix}-000").to_ascii_lowercase()])
    );
}

#[test]
fn backupdr_vault_iam_unset_allowlist_unconditional_failure_with_2000_principals_stays_failed() {
    let members: Vec<String> = (0..600)
        .map(|i| format!("user:principal-{i:04}@{LONG_NAME_PAD}.northwind-large-org.example"))
        .collect();
    let defaults = EssentialEightSettings::defaults();

    // Case 1: UNRESTRICTED BackupVault + unset allowlist + 2,000 principals stays Failed.
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "UNRESTRICTED"
        }));
        snap.backup_vaults.gaps.push(SourceError::PartialListing);
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
        }));

        let res = evaluate_rule(
            rules::BACKUPDR_VAULT_IAM_CONTROLS,
            &snap,
            &Parameters::default(),
            &defaults,
        );
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert!(judged_data["restrictedPrincipals"].is_null());
        assert!(judged_data["unapprovedOmitted"].is_null());
        assert!(has_label(&res, "Unrestricted BackupVault"));
        assert!(has_label(&res, "Not read"));
        assert!(has_label(&res, "Approved backup admins unset"));
    }

    // Case 2: Public backup grant (allUsers) + unset allowlist + 2,000 principals stays Failed.
    {
        let mut public_members = members;
        public_members.push("allUsers".to_owned());
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        snap.backup_vaults.gaps.push(SourceError::PartialListing);
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": public_members }]
        }));

        let res = evaluate_rule(
            rules::BACKUPDR_VAULT_IAM_CONTROLS,
            &snap,
            &Parameters::default(),
            &defaults,
        );
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert!(judged_data["restrictedPrincipals"].is_null());
        assert!(judged_data["unapprovedOmitted"].is_null());
        assert!(has_label(&res, "Public backup access"));
        assert!(has_label(&res, "Not read"));
        assert!(has_label(&res, "Approved backup admins unset"));
    }
}

#[test]
fn backupdr_vault_iam_1240_unapproved_principals_with_gap_does_not_starve_failing_observations() {
    let mut snap = empty_snapshot();
    snap.backup_vaults.items.push(json!({
        "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
        "state": "ACTIVE",
        "accessRestriction": "WITHIN_ORGANIZATION"
    }));
    snap.backup_vaults.gaps.push(SourceError::PartialListing);
    let members: Vec<String> = (0..1240)
        .map(|i| format!("user:principal-{i:04}@northwind-large-org.example"))
        .collect();
    snap.iam_policy = Ok(json!({
        "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
    }));

    let e8 = full_e8_settings();
    let res = evaluate_rule(
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        &snap,
        &Parameters::default(),
        &e8,
    );
    let bundle = assert_fits_and_replays(&res, Outcome::Failed);
    let judged_data = &bundle.record["judged"]["data"];
    assert_eq!(judged_data["unapprovedOmitted"].as_u64(), Some(1239));
    assert_eq!(
        judged_data["restrictedPrincipals"],
        json!(["user:principal-0000@northwind-large-org.example"])
    );
    assert!(has_label(&res, "Not read"));
    assert!(count_label(&res, "Unapproved backup principal") >= 50);
    assert_eq!(count_omitted_rows(&res), 1);
}

#[test]
fn backupdr_vault_iam_trimmed_export_retains_unapproved_principal_for_v2_replay_compat() {
    let e8 = full_e8_settings();
    let rule = rules::BACKUPDR_VAULT_IAM_CONTROLS;

    // (a) + (b) Branch 2: untrimmed judged payload exceeds portable::MAX_BYTES; trimming retains
    // the approved principal plus at least one unapproved principal alongside unapprovedOmitted,
    // so stripping unapprovedOmitted (lenient @2 verifier ignoring the field) still replays Failed.
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        snap.backup_vaults.gaps.push(SourceError::PartialListing);
        const UNAPPROVED_PRINCIPALS: usize = 600;
        let mut members: Vec<String> = (0..UNAPPROVED_PRINCIPALS)
            .map(|i| format!("user:principal-{i:04}@{LONG_NAME_PAD}.northwind-large-org.example"))
            .collect();
        members.push("group:backup-admins@northwind.example".to_owned());
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
        }));

        let res = evaluate_rule(rule, &snap, &Parameters::default(), &e8);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert_eq!(
            judged_data["unapprovedOmitted"].as_u64(),
            Some((UNAPPROVED_PRINCIPALS - 1) as u64)
        );
        let kept_principals: Vec<&str> = judged_data["restrictedPrincipals"]
            .as_array()
            .expect("restrictedPrincipals must be an array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(kept_principals.contains(&"group:backup-admins@northwind.example"));
        assert!(
            kept_principals
                .iter()
                .any(|p| *p != "group:backup-admins@northwind.example"),
            "trimmed judged payload must retain at least one unapproved principal"
        );
        assert!(has_label(&res, "Not read"));
        assert!(count_label(&res, "Unapproved backup principal") > 0);
        assert_eq!(count_omitted_rows(&res), 1);

        let mut stripped = bundle;
        let removed = stripped.record["judged"]["data"]
            .as_object_mut()
            .expect("judged.data must be an object")
            .remove("unapprovedOmitted");
        assert!(
            removed.is_some(),
            "trimmed bundle must carry unapprovedOmitted before stripping"
        );
        let verified = readdress_and_verify(stripped, rule)
            .expect("lenient @2 replay ignoring unapprovedOmitted must still verify");
        assert_eq!(verified.outcome, Outcome::Failed);
    }

    // (a) + (b) Branch 1: untrimmed judged payload fits keeping(0) but starves failing
    // observations; trimming retains all 120 failing observations AND keeps one unapproved
    // principal so lenient @2 replay still produces Failed.
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        snap.inherited_policies = Some(Vec::new());
        let prefix = "principalSet://iam.googleapis.com/projects/123456789012/locations/global";
        let suffix = "workloadIdentityPools/prod-pool/attribute.repository/northwind-org/app";
        let mut members: Vec<String> = (0..120)
            .map(|i| format!("{prefix}/{suffix}-{i:03}"))
            .collect();
        members.push("group:backup-admins@northwind.example".to_owned());
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
        }));

        let res = evaluate_rule(rule, &snap, &Parameters::default(), &e8);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_label(&res, "Unapproved backup principal"), 120);
        assert_eq!(count_omitted_rows(&res), 0);
        assert_eq!(
            bundle.record["judged"]["data"]["unapprovedOmitted"].as_u64(),
            Some(119)
        );

        let mut stripped = bundle;
        let removed = stripped.record["judged"]["data"]
            .as_object_mut()
            .expect("judged.data must be an object")
            .remove("unapprovedOmitted");
        assert!(removed.is_some());
        let verified = readdress_and_verify(stripped, rule)
            .expect("lenient @2 replay ignoring unapprovedOmitted must still verify");
        assert_eq!(verified.outcome, Outcome::Failed);
    }

    // (c) Pre-PR @2 payloads omitting unapprovedOmitted verify cleanly on the new verifier
    // for both Passed and Failed outcomes.
    {
        let mut pass_snap = empty_snapshot();
        pass_snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        pass_snap.inherited_policies = Some(Vec::new());
        pass_snap.iam_policy = Ok(json!({
            "bindings": [{
                "role": "roles/backupdr.admin",
                "members": ["group:backup-admins@northwind.example"]
            }]
        }));
        let pass_res = evaluate_rule(rule, &pass_snap, &Parameters::default(), &e8);
        let mut pre_pr_pass = assert_fits_and_replays(&pass_res, Outcome::Passed);
        pre_pr_pass.record["judged"]["data"] = json!({
            "noActiveVaults": false,
            "hasUnrestrictedVault": false,
            "hasPublicBackupGrant": false,
            "restrictedPrincipals": ["group:backup-admins@northwind.example"]
        });
        let pass_data = pre_pr_pass.record["judged"]["data"]
            .as_object()
            .expect("judged.data must be an object");
        assert!(!pass_data.contains_key("unapprovedOmitted"));
        let verified_pass = readdress_and_verify(pre_pr_pass, rule)
            .expect("pre-PR Passed payload omitting unapprovedOmitted must verify");
        assert_eq!(verified_pass.outcome, Outcome::Passed);

        let mut fail_snap = pass_snap;
        fail_snap.iam_policy = Ok(json!({
            "bindings": [{
                "role": "roles/backupdr.admin",
                "members": [
                    "group:backup-admins@northwind.example",
                    "user:legacy-unapproved@northwind.example"
                ]
            }]
        }));
        let fail_res = evaluate_rule(rule, &fail_snap, &Parameters::default(), &e8);
        let mut pre_pr_fail = assert_fits_and_replays(&fail_res, Outcome::Failed);
        pre_pr_fail.record["judged"]["data"] = json!({
            "noActiveVaults": false,
            "hasUnrestrictedVault": false,
            "hasPublicBackupGrant": false,
            "restrictedPrincipals": [
                "group:backup-admins@northwind.example",
                "user:legacy-unapproved@northwind.example"
            ]
        });
        let fail_data = pre_pr_fail.record["judged"]["data"]
            .as_object()
            .expect("judged.data must be an object");
        assert!(!fail_data.contains_key("unapprovedOmitted"));
        let verified_fail = readdress_and_verify(pre_pr_fail, rule)
            .expect("pre-PR Failed payload omitting unapprovedOmitted must verify");
        assert_eq!(verified_fail.outcome, Outcome::Failed);
    }
}

#[test]
fn backupdr_vault_iam_falls_back_to_zero_unapproved_when_one_cannot_fit_or_starves_observations() {
    let e8 = full_e8_settings();
    let rule = rules::BACKUPDR_VAULT_IAM_CONTROLS;

    // 1. Giant approved allowlist (300 principals serialized in settings, setting observation, and
    //    judged -> ~48 KiB) plus a large unapproved principal (25 KiB) that cannot fit even when
    //    keep_unapproved = 1: falls back cleanly to keep_unapproved = 0, preserving Outcome::Failed
    //    and the gap.
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        snap.backup_vaults.gaps.push(SourceError::PartialListing);
        let approved: Vec<String> = (0..300)
            .map(|i| format!("user:approved-{i:04}@northwind-large-org.example"))
            .collect();
        let approved_refs: Vec<&str> = approved.iter().map(String::as_str).collect();
        let large_e8 = e8.clone().with_approved_backup_admins(&approved_refs);
        let mut members = approved;
        members.push(format!("user:{}@northwind.example", "u".repeat(25_000)));
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": members }]
        }));

        let res = evaluate_rule(rule, &snap, &Parameters::default(), &large_e8);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert_eq!(judged_data["unapprovedOmitted"].as_u64(), Some(1));
        assert_eq!(
            judged_data["restrictedPrincipals"]
                .as_array()
                .expect("restrictedPrincipals must be an array")
                .len(),
            300
        );
        assert!(has_label(&res, "Not read"));
        assert_eq!(count_omitted_rows(&res), 1);
    }

    // 2. Branch 2 starvation fallback: two 55 KiB unapproved principals exceed MAX_BYTES untrimmed;
    //    keep_unapproved = 1 fits keeping(0) but starves the 12 KiB gap and failing observation,
    //    so trimming falls back to keep_unapproved = 0 and retains both observations.
    {
        let now = run_time();
        let giant_a = format!("user:{}@northwind.example", "a".repeat(55_000));
        let giant_b = format!("user:{}@northwind.example", "b".repeat(55_000));
        let eval = RuleEvaluation {
            evaluation: Evaluation {
                outcome: Outcome::Failed,
                coverage: Coverage::complete(),
                facts: vec![
                    Fact {
                        key: "not-read-0".to_owned(),
                        label: "Not read",
                        detail: format!(
                            "Part of the project could not be read: {}",
                            "g".repeat(12_000)
                        ),
                        source: "Backup and DR IAM",
                    },
                    Fact {
                        key: "unapproved-backup-principal-0".to_owned(),
                        label: "Unapproved backup principal",
                        detail: "Unapproved principal holds roles/backupdr.admin.".to_owned(),
                        source: "Backup and DR IAM",
                    },
                ],
            },
            settings: Some(e8.backupdr_vault_iam.clone()),
            blocking_settings: Vec::new(),
            judged: Some(json!({
                "kind": "evaluated",
                "data": {
                    "noActiveVaults": false,
                    "hasUnrestrictedVault": false,
                    "hasPublicBackupGrant": false,
                    "restrictedPrincipals": [
                        "group:backup-admins@northwind.example",
                        giant_a,
                        giant_b
                    ]
                }
            })),
        };

        let res = fit_check_result(&rule, &project(), eval, now, now);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert_eq!(judged_data["unapprovedOmitted"].as_u64(), Some(2));
        assert_eq!(
            judged_data["restrictedPrincipals"],
            json!(["group:backup-admins@northwind.example"])
        );
        assert!(has_label(&res, "Not read"));
        assert!(has_label(&res, "Unapproved backup principal"));
        assert_eq!(count_omitted_rows(&res), 0);
    }

    // 3. Branch 1 starvation fallback: a single 55 KiB unapproved principal fits keeping(0)
    //    untrimmed (starving the 12 KiB gap and failing observation); keep_unapproved = 1 leaves
    //    them starved, so trimming falls back to keep_unapproved = 0 and retains both.
    {
        let now = run_time();
        let giant_a = format!("user:{}@northwind.example", "a".repeat(55_000));
        let eval = RuleEvaluation {
            evaluation: Evaluation {
                outcome: Outcome::Failed,
                coverage: Coverage::complete(),
                facts: vec![
                    Fact {
                        key: "not-read-0".to_owned(),
                        label: "Not read",
                        detail: format!(
                            "Part of the project could not be read: {}",
                            "g".repeat(12_000)
                        ),
                        source: "Backup and DR IAM",
                    },
                    Fact {
                        key: "unapproved-backup-principal-0".to_owned(),
                        label: "Unapproved backup principal",
                        detail: "Unapproved principal holds roles/backupdr.admin.".to_owned(),
                        source: "Backup and DR IAM",
                    },
                ],
            },
            settings: Some(e8.backupdr_vault_iam.clone()),
            blocking_settings: Vec::new(),
            judged: Some(json!({
                "kind": "evaluated",
                "data": {
                    "noActiveVaults": false,
                    "hasUnrestrictedVault": false,
                    "hasPublicBackupGrant": false,
                    "restrictedPrincipals": [
                        "group:backup-admins@northwind.example",
                        giant_a
                    ]
                }
            })),
        };

        let res = fit_check_result(&rule, &project(), eval, now, now);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let judged_data = &bundle.record["judged"]["data"];
        assert_eq!(judged_data["unapprovedOmitted"].as_u64(), Some(1));
        assert_eq!(
            judged_data["restrictedPrincipals"],
            json!(["group:backup-admins@northwind.example"])
        );
        assert!(has_label(&res, "Not read"));
        assert!(has_label(&res, "Unapproved backup principal"));
        assert_eq!(count_omitted_rows(&res), 0);
    }
}

#[test]
fn boundary_cases_approved_principals_single_giant_observation_and_multibyte_utf8() {
    // 1. 2,000 approved principals cannot be trimmed from BackupVaultIamInputs without changing
    //    semantics -> falls back cleanly to export_too_large and replays as InsufficientEvidence.
    {
        let mut snap = empty_snapshot();
        snap.backup_vaults.items.push(json!({
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/primary"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_ORGANIZATION"
        }));
        let approved: Vec<String> = (0..600)
            .map(|i| format!("user:approved-{i:04}@{LONG_NAME_PAD}.northwind-large-org.example"))
            .collect();
        let refs: Vec<&str> = approved.iter().map(String::as_str).collect();
        snap.iam_policy = Ok(json!({
            "bindings": [{ "role": "roles/backupdr.admin", "members": approved }]
        }));
        let e8 = full_e8_settings().with_approved_backup_admins(&refs);
        let res = evaluate_rule(
            rules::BACKUPDR_VAULT_IAM_CONTROLS,
            &snap,
            &Parameters::default(),
            &e8,
        );
        assert_fits_and_replays(&res, Outcome::InsufficientEvidence);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.key == "evidence-gap-export-size" && o.label == "Evidence gap"),
            "expected evidence-gap-export-size observation when approved principals exceed portable::MAX_BYTES"
        );
    }

    // 2. Single oversized observation (len == 1, > 64 KiB) trims to keeping(0) with singular
    //    "1 additional observation" summary row while preserving Outcome::Failed.
    {
        let now = run_time();
        let eval = RuleEvaluation::from(Evaluation {
            outcome: Outcome::Failed,
            coverage: Coverage::complete(),
            facts: vec![Fact {
                key: "giant-role-grant".to_owned(),
                label: "Basic role granted",
                detail: "x".repeat(70_000),
                source: "Cloud Resource Manager projects.getIamPolicy",
            }],
        });
        let res = fit_check_result(&rules::BASIC_ROLES, &project(), eval, now, now);
        assert_fits_and_replays(&res, Outcome::Failed);
        assert_eq!(count_omitted_rows(&res), 1);
        let summary = res
            .observations()
            .iter()
            .find(|o| o.key == "omitted-observations")
            .expect("expected omitted-observations row");
        assert!(summary.detail.contains("1 additional observation "));
    }

    // 3. Multi-byte UTF-8 observations near portable::MAX_BYTES are sized in UTF-8 bytes.
    {
        let now = run_time();
        let mut facts = vec![Fact {
            key: "not-read-0".to_owned(),
            label: "Not read",
            detail: "Part of the project could not be read: partial listing.".to_owned(),
            source: "Cloud Storage buckets.list and buckets.getIamPolicy",
        }];
        let utf8_chunk = "バケット-🔒-αβγ-éàü-".repeat(8);
        for i in 0..300 {
            facts.push(Fact {
                key: format!("bucket-utf8-{i:03}"),
                label: "Fine-grained access",
                detail: format!("Bucket {utf8_chunk}-{i:03} uses fine-grained ACLs."),
                source: "Cloud Storage buckets.list and buckets.getIamPolicy",
            });
        }
        let eval = RuleEvaluation::from(Evaluation {
            outcome: Outcome::Failed,
            coverage: Coverage::complete(),
            facts,
        });
        let res = fit_check_result(&rules::BUCKET_UNIFORM_ACCESS, &project(), eval, now, now);
        let bundle = assert_fits_and_replays(&res, Outcome::Failed);
        let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
        assert!(bytes.len() <= portable::MAX_BYTES);
        assert!(bytes.len() > portable::MAX_BYTES - 2048);
        assert!(has_label(&res, "Not read"));
        assert!(count_label(&res, "Fine-grained access") > 0);
        assert_eq!(count_omitted_rows(&res), 1);
    }
}
