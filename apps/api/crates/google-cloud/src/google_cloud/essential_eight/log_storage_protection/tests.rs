//! Pass, fail and insufficient evidence for `google-cloud.logging-bucket-and-sink-immutability`
//! on hand-written Cloud Logging, Cloud Storage and Resource Manager responses, and offline
//! replay of every outcome.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use super::{
    APPROVED_LOG_ADMIN_PRINCIPALS, LOG_BUCKETS, LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    MIN_LOG_RETENTION_DAYS, valid_log_bucket_id,
};
use crate::{
    connector_contract::{CheckResult, CoverageState, Outcome, portable},
    google_cloud::{
        Parameters,
        collect::{InheritedPolicy, Project, Snapshot},
        essential_eight::{EssentialEightSettings, JUDGES},
        rules::{RULES, results_with_settings},
        source::{Listing, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";
const ADMIN: &str = "group:log-admins@northwind.example";
const SINK_BUCKET: &str = "northwind-audit-archive";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn listing(items: Vec<Value>) -> Listing {
    Listing {
        items,
        ..Listing::default()
    }
}

fn log_bucket(id: &str, locked: bool, days: u32) -> Value {
    json!({
        "name": format!("projects/{PROJECT}/locations/global/buckets/{id}"),
        "lifecycleState": "ACTIVE",
        "locked": locked,
        "retentionDays": days
    })
}

fn storage_sink(bucket: &str) -> Value {
    json!({
        "name": format!("projects/{PROJECT}/sinks/archive"),
        "destination": format!("storage.googleapis.com/{bucket}"),
        "filter": "logName:\"cloudaudit.googleapis.com\""
    })
}

fn storage_bucket(name: &str, locked: bool, days: i64) -> Value {
    json!({
        "name": name,
        "retentionPolicy": {
            "retentionPeriod": (days * 86_400).to_string(),
            "isLocked": locked,
            "effectiveTime": "2026-01-01T00:00:00Z"
        }
    })
}

fn policy(bindings: Value) -> Value {
    json!({ "bindings": bindings })
}

/// A project whose `_Default` and `security` buckets are locked for 400 days, whose one sink
/// writes to a bucket locked for a year, and where only the approved group and Google's own
/// service agents hold log administration roles.
fn protected() -> Snapshot {
    let mut snapshot = Snapshot::empty(Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: Some("415104041262".to_owned()),
        ancestors: None,
    });
    snapshot.log_buckets = listing(vec![
        log_bucket("_Default", true, 400),
        log_bucket("security", true, 400),
        json!({
            "name": format!("projects/{PROJECT}/locations/global/buckets/_Required"),
            "lifecycleState": "ACTIVE",
            "retentionDays": 400
        }),
    ]);
    snapshot.logging_sinks = listing(vec![storage_sink(SINK_BUCKET)]);
    snapshot.buckets = listing(vec![storage_bucket(SINK_BUCKET, true, 365)]);
    snapshot.iam_policy = Ok(policy(json!([
        { "role": "roles/logging.admin", "members": [ADMIN] },
        { "role": "roles/editor", "members": [
            "serviceAccount:415104041262@cloudservices.gserviceaccount.com",
            "serviceAccount:service-415104041262@gcp-sa-logging.iam.gserviceaccount.com"
        ] },
        { "role": "roles/viewer", "members": ["user:auditor@northwind.example"] }
    ])));
    snapshot.inherited_policies = Some(vec![InheritedPolicy {
        resource: "organizations/1234".to_owned(),
        policy: Ok(policy(json!([
            { "role": "roles/logging.configWriter", "members": ["GROUP:Log-Admins@Northwind.example"] }
        ]))),
    }]);
    snapshot
}

fn configured() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_log_buckets(&["_Default", "security"])
        .with_min_log_retention_days(365)
        .with_approved_log_admins(&[ADMIN])
}

fn run(snapshot: &Snapshot, settings: &EssentialEightSettings) -> CheckResult {
    results_with_settings(
        snapshot,
        &Parameters::default(),
        settings,
        now() - Duration::minutes(2),
        now(),
    )
    .into_iter()
    .find(|result| result.collection().rule.id == LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id)
    .expect("the log protection rule must produce a result")
}

fn assert_replays(result: &CheckResult) {
    assert!(portable::fits("northwind", result));
    let bundle = portable::export("northwind", result).expect("bundle must export");
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES)
        .unwrap_or_else(|err| panic!("log protection bundle failed replay: {err}"));
}

fn labels(result: &CheckResult) -> Vec<&str> {
    result
        .observations()
        .iter()
        .map(|observation| observation.label.as_str())
        .collect()
}

#[test]
fn locked_buckets_and_approved_admins_pass() {
    let result = run(&protected(), &configured());
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(labels(&result).contains(&"Locked log bucket"));
    assert!(labels(&result).contains(&"Locked sink bucket"));
    assert_replays(&result);

    // `_Required` counts as locked for 400 days, and no Cloud Storage sink needs nothing more.
    let mut required_only = protected();
    required_only.logging_sinks = Listing::default();
    let result = run(
        &required_only,
        &configured().with_log_buckets(&["_Required"]),
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_replays(&result);

    // Confirming no named bucket checks only sinks and administrators.
    let result = run(&protected(), &configured().with_log_buckets(&[]));
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_replays(&result);
}

#[test]
fn unlocked_missing_or_short_buckets_fail() {
    let mut unlocked = protected();
    unlocked.log_buckets.items[1] = log_bucket("security", false, 400);
    let result = run(&unlocked, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Log bucket not locked"));
    assert_replays(&result);

    // An unlocked bucket fails even before any setting but the bucket list is chosen.
    let result = run(
        &unlocked,
        &EssentialEightSettings::defaults().with_log_buckets(&["security"]),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_replays(&result);

    // `locked` is a proto3 bool that an unlocked bucket may omit.
    let mut omitted = protected();
    omitted.log_buckets.items[1]
        .as_object_mut()
        .unwrap()
        .remove("locked");
    assert_eq!(run(&omitted, &configured()).outcome(), Outcome::Failed);

    let mut short = protected();
    short.log_buckets.items[0] = log_bucket("_Default", true, 30);
    let result = run(&short, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Log retention too short"));
    assert_replays(&result);

    let mut deleting = protected();
    deleting.log_buckets.items[1]["lifecycleState"] = json!("DELETE_REQUESTED");
    let result = run(&deleting, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Log bucket not active"));
    assert_replays(&result);

    let result = run(
        &protected(),
        &configured().with_log_buckets(&["security", "siem-archive"]),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Log bucket not found"));
    assert_replays(&result);
}

#[test]
fn sinks_to_unlocked_or_short_storage_buckets_fail() {
    let mut unlocked = protected();
    unlocked.buckets = listing(vec![storage_bucket(SINK_BUCKET, false, 365)]);
    let result = run(&unlocked, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Sink bucket not locked"));
    assert_replays(&result);

    let mut no_policy = protected();
    no_policy.buckets = listing(vec![json!({ "name": SINK_BUCKET })]);
    assert_eq!(run(&no_policy, &configured()).outcome(), Outcome::Failed);

    let mut short = protected();
    short.buckets = listing(vec![storage_bucket(SINK_BUCKET, true, 30)]);
    let result = run(&short, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Sink bucket retention too short"));
    assert_replays(&result);

    // A disabled sink is not checked.
    let mut disabled = unlocked.clone();
    disabled.logging_sinks.items[0]["disabled"] = json!(true);
    let result = run(&disabled, &configured());
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_replays(&result);
}

#[test]
fn unapproved_or_public_log_admins_fail() {
    let mut direct = protected();
    direct.iam_policy = Ok(policy(json!([
        { "role": "roles/logging.admin", "members": [ADMIN, "user:dev@northwind.example"] }
    ])));
    let result = run(&direct, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Unapproved log administrator"));
    assert_replays(&result);

    let mut inherited = protected();
    inherited.inherited_policies = Some(vec![InheritedPolicy {
        resource: "folders/77".to_owned(),
        policy: Ok(policy(json!([
            { "role": "roles/owner", "members": ["user:founder@northwind.example"] }
        ]))),
    }]);
    let result = run(&inherited, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_replays(&result);

    // A public grant fails whatever the approved list says.
    let mut public = protected();
    public.iam_policy = Ok(policy(json!([
        { "role": "roles/logging.configWriter", "members": ["allUsers"] }
    ])));
    let result = run(
        &public,
        &EssentialEightSettings::defaults().with_log_buckets(&[]),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(labels(&result).contains(&"Public log administration grant"));
    assert_replays(&result);
}

#[test]
fn unset_settings_and_incomplete_reads_never_pass() {
    let result = run(&protected(), &EssentialEightSettings::defaults());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.blocking_settings(),
        [
            LOG_BUCKETS.key,
            MIN_LOG_RETENTION_DAYS.key,
            APPROVED_LOG_ADMIN_PRINCIPALS.key
        ]
    );
    assert_replays(&result);

    let unset_admins = EssentialEightSettings::defaults()
        .with_log_buckets(&["_Default"])
        .with_min_log_retention_days(365);
    let result = run(&protected(), &unset_admins);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.blocking_settings(),
        [APPROVED_LOG_ADMIN_PRINCIPALS.key]
    );
    assert_replays(&result);

    for gap in [
        SourceError::PaginationGap,
        SourceError::PermissionDenied,
        SourceError::ApiDisabled,
    ] {
        let mut buckets = protected();
        buckets.log_buckets = Listing {
            items: vec![log_bucket("_Default", true, 400)],
            gaps: vec![gap],
            unreachable: Vec::new(),
        };
        let result = run(&buckets, &configured());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert!(labels(&result).contains(&"Log bucket not read"));
        assert_replays(&result);

        let mut sinks = protected();
        sinks.logging_sinks.gaps.push(gap);
        let result = run(&sinks, &configured());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert_replays(&result);

        let mut iam = protected();
        iam.inherited_policies = Some(vec![InheritedPolicy {
            resource: "organizations/1234".to_owned(),
            policy: Err(gap),
        }]);
        let result = run(&iam, &configured());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert!(labels(&result).contains(&"Not read"));
        assert_replays(&result);
    }

    let mut outside = protected();
    outside.buckets = Listing::default();
    let result = run(&outside, &configured());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&result).contains(&"Sink bucket outside the project"));
    assert_replays(&result);

    let mut odd = protected();
    odd.log_buckets.items[0]["locked"] = json!("yes");
    let result = run(&odd, &configured());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&result).contains(&"Log bucket lock unreadable"));
    assert_replays(&result);
}

#[test]
fn listing_inherited_roles_needs_organization_scope() {
    let mut project_only = protected();
    project_only.inherited_policies = None;
    let result = run(&project_only, &configured());
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert!(labels(&result).contains(&"Inherited roles not read"));
    assert_replays(&result);
}

#[test]
fn tampered_records_do_not_replay() {
    let result = run(&protected(), &configured());
    let mut bundle = portable::export("northwind", &result).unwrap();
    bundle.record["outcome"] = json!("failed");
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    assert!(
        portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES).is_err()
    );
}

#[test]
fn bucket_ids_follow_cloud_logging_rules() {
    for valid in ["_Default", "_Required", "security-logs", "audit.2026"] {
        assert!(valid_log_bucket_id(valid), "{valid}");
    }
    for invalid in ["", "has space", "slash/name", &"a".repeat(101)] {
        assert!(!valid_log_bucket_id(invalid), "{invalid}");
    }
}
