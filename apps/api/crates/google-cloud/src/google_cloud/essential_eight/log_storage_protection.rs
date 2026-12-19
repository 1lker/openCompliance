//! `google-cloud.logging-bucket-and-sink-immutability`: the Cloud Logging buckets that hold
//! security logs are locked with enough retention, Cloud Storage buckets that log sinks export to
//! enforce a locked retention policy, and only approved administrators hold roles that can change
//! or delete log buckets and sinks (partial automated evidence for ISM-1815).
//!
//! Which log buckets matter, the minimum retention, and the approved administrators belong to the
//! operator: all three start unset, and the rule returns `insufficient_evidence` until they are
//! set, unless an unconditional failure (an unlocked bucket, a sink to an unlocked Cloud Storage
//! bucket, or a public grant of a log administration role) already decides it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::{
    collect::{InheritedPolicy, Snapshot},
    essential_eight_constants::{
        days_to_seconds, normalize_iam_principal, normalize_token_lower, parse_retention_seconds,
        valid_gcp_iam_principal,
    },
    rules::{Fact, RuleEvaluation, gap_facts, listed, rule},
    source::SourceError,
};
use super::{
    JudgedPayload, PARAMETERS, finalize_judged, parse_judged, push_unique_gaps,
    with_setting_not_set,
};
use crate::{
    connector_contract::{
        Outcome, RuleIdentity,
        catalog::{CatalogRule, RuleVersion},
        portable::Judged,
    },
    test_settings::{self, Kind, Parameter, Settings},
};

pub(super) const LOG_PROTECTION_SOURCE: &str = "Cloud Logging v2 buckets.list and sinks.list, Cloud Storage v1 buckets.list, and Resource Manager getIamPolicy";
const BUCKETS_SOURCE: &str = "Cloud Logging v2 buckets.list";
const SINKS_SOURCE: &str = "Cloud Logging v2 sinks.list";
const STORAGE_SOURCE: &str = "Cloud Storage v1 buckets.list";
const IAM_SOURCE: &str = "Resource Manager getIamPolicy";

/// The position of this rule in [`PARAMETERS`].
pub(super) const PARAMETERS_INDEX: usize = 13;

/// Cloud Logging keeps logs in a bucket for at most 3650 days:
/// https://cloud.google.com/logging/docs/buckets#custom-retention
const MAX_LOG_RETENTION_DAYS: u16 = 3650;

/// Google locks the `_Required` bucket and keeps its logs for 400 days:
/// https://cloud.google.com/logging/docs/routing/overview#required-bucket
const REQUIRED_BUCKET: &str = "_Required";
const REQUIRED_BUCKET_RETENTION_DAYS: u32 = 400;

/// Roles that can change or delete log buckets and sinks (directly, or by holding every
/// permission in the project).
const LOG_ADMIN_ROLES: &[&str] = &[
    "roles/logging.admin",
    "roles/logging.configwriter",
    "roles/owner",
    "roles/editor",
];

pub const LOGGING_BUCKET_AND_SINK_IMMUTABILITY: RuleIdentity = rule(
    "google-cloud.logging-bucket-and-sink-immutability",
    "google-cloud.logging-bucket-and-sink-immutability@1",
    &[
        "logging.buckets.list",
        "logging.sinks.list",
        "storage.buckets.list",
        "resourcemanager.projects.getIamPolicy",
    ],
    "gcp-logging-bucket-and-sink-immutability",
    "Security log buckets are locked and only approved administrators can change them",
    "The Cloud Logging buckets the operator names are locked with at least the minimum retention, every enabled sink to Cloud Storage writes to a bucket with a locked retention policy of at least that length, and only approved principals hold Logging Admin, Logs Configuration Writer, Owner, or Editor on the project or above it.",
);

pub const CATALOG_LOGGING_BUCKET_AND_SINK_IMMUTABILITY: CatalogRule = CatalogRule {
    rule: LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    resource_scope: "Cloud Logging log buckets and sinks of each Google Cloud project, the Cloud Storage buckets its sinks export to, and the project's (plus inherited folder and organization) IAM allow policies.",
    how_to_fix: "Lock each security log bucket (gcloud logging buckets update BUCKET --location=LOCATION --locked) after setting its retention, lock the retention policy of every Cloud Storage bucket a log sink exports to, and remove Logging Admin, Logs Configuration Writer, Owner, and Editor from everyone who is not an approved log administrator. Name the log buckets, minimum retention, and approved administrators on this test's Settings page.",
    versions: &[RuleVersion {
        version: LOGGING_BUCKET_AND_SINK_IMMUTABILITY.version,
        why_it_matters: None,
        checks: "Lists Cloud Logging buckets in every location and checks each named bucket is active, locked, and keeps logs for at least the minimum retention (the _Required bucket counts as locked for 400 days); lists enabled sinks that export to Cloud Storage and checks the destination bucket's retention policy is locked and long enough; reads the project's and inherited IAM allow policies for principals holding Logging Admin, Logs Configuration Writer, Owner, or Editor against the approved list (ISM-1815). With a list of projects inherited policies are not read, and the result says so.",
        passes_when: "Every named log bucket is active, locked, and keeps logs long enough, every enabled Cloud Storage sink writes to a locked bucket that keeps them long enough, and only approved principals hold log administration roles.",
        fails_when: "A named log bucket is missing, unlocked, not active, or keeps logs for less than the minimum; a sink writes to a Cloud Storage bucket without a locked retention policy or with too short a one; or an unapproved or public principal holds a log administration role.",
        insufficient_when: "A setting is unset, a sink exports to a Cloud Storage bucket outside the project, a bucket's lock or retention cannot be read, an IAM allow policy cannot be read, or Cloud Logging or Cloud Storage is unreadable or the listing is incomplete.",
    }],
};

pub const LOG_BUCKETS: Parameter = Parameter {
    key: "log_buckets",
    label: "Security log buckets",
    description: "Cloud Logging bucket IDs that hold your security logs and must be locked, such as _Default or a central security-logs bucket. Confirm none to check only sinks and administrators.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_log_bucket_id,
    name_hint: "Cloud Logging bucket ID: 1 to 100 letters, digits, underscores, hyphens, or periods",
    ignore_case: false,
};

pub const MIN_LOG_RETENTION_DAYS: Parameter = Parameter {
    key: "min_log_retention_days",
    label: "Minimum log retention (days)",
    description: "Minimum number of days a named log bucket, or a Cloud Storage bucket a log sink exports to, must keep logs.",
    kind: Kind::Days,
    default: None,
    valid_name: test_settings::valid_days_in_range::<1, MAX_LOG_RETENTION_DAYS>,
    name_hint: "1 to 3650 days (the Cloud Logging maximum retention)",
    ignore_case: false,
};

pub const APPROVED_LOG_ADMIN_PRINCIPALS: Parameter = Parameter {
    key: "approved_log_admin_principals",
    label: "Approved log administrators",
    description: "Google Cloud IAM principals permitted to hold Logging Admin, Logs Configuration Writer, Owner, or Editor on the project, its folders, or its organization.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_gcp_iam_principal,
    name_hint: "Google Cloud IAM principal identifier (user:..., group:..., serviceAccount:..., domain:..., principal://..., or principalSet://...)",
    ignore_case: true,
};

/// Cloud Logging bucket IDs: up to 100 letters, digits, underscores, hyphens, and periods:
/// https://cloud.google.com/logging/docs/buckets#create_bucket
pub(super) fn valid_log_bucket_id(value: &str) -> bool {
    (1..=100).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// What one named Cloud Logging bucket looks like, in every location that holds it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LogBucketRecord {
    id: String,
    /// How many buckets with this ID were listed (one per location).
    found: usize,
    /// Buckets with this ID that are not locked or not active.
    unprotected: usize,
    /// Buckets with this ID whose lock, state, or retention was not reported.
    unreadable: usize,
    /// The shortest retention among the locked, active buckets with this ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_retention_days: Option<u32>,
}

/// Cloud Storage buckets that enabled log sinks export to.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SinkBuckets {
    locked: usize,
    unlocked: usize,
    outside_project: usize,
    unreadable: usize,
    /// The shortest locked retention among `locked`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_retention_seconds: Option<i64>,
}

/// What offline replay needs to reach the same outcome under the recorded settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LogProtectionInputs {
    buckets_read: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    log_buckets: Vec<LogBucketRecord>,
    sinks_read: bool,
    #[serde(default)]
    sink_buckets: SinkBuckets,
    iam_read: bool,
    public_admin: bool,
    /// Principals holding a log administration role who are not approved (0 while the approved
    /// list is unset).
    unapproved_admins: usize,
}

impl LogProtectionInputs {
    fn consistent(&self, settings: &Settings) -> bool {
        let named: BTreeSet<String> = settings
            .names(LOG_BUCKETS.key)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let named: Vec<&str> = named.iter().map(String::as_str).collect();
        let recorded: Vec<&str> = self.log_buckets.iter().map(|b| b.id.as_str()).collect();
        let sinks = self.sink_buckets;
        recorded == named
            && self.log_buckets.iter().all(|bucket| {
                bucket.unprotected + bucket.unreadable <= bucket.found
                    && (bucket.min_retention_days.is_some()
                        == (bucket.found > bucket.unprotected + bucket.unreadable))
            })
            && (sinks.min_retention_seconds.is_some() == (sinks.locked > 0))
            && (self.unapproved_admins == 0
                || settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key).is_some())
    }
}

fn log_protection_outcome(inputs: &LogProtectionInputs, settings: &Settings) -> Outcome {
    let min_days = settings.days(MIN_LOG_RETENTION_DAYS.key).map(u32::from);
    let min_seconds = min_days.and_then(|days| days_to_seconds(i64::from(days)));
    let sinks = inputs.sink_buckets;

    let mut failed = inputs.public_admin || inputs.unapproved_admins > 0 || sinks.unlocked > 0;
    let mut undecided = settings.names(LOG_BUCKETS.key).is_none()
        || settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key).is_none()
        || !inputs.iam_read
        || !inputs.sinks_read
        || sinks.outside_project > 0
        || sinks.unreadable > 0;

    for bucket in &inputs.log_buckets {
        if bucket.found == 0 {
            if inputs.buckets_read {
                failed = true;
            } else {
                undecided = true;
            }
        }
        if bucket.unprotected > 0 {
            failed = true;
        }
        if bucket.unreadable > 0 {
            undecided = true;
        }
        if let Some(days) = bucket.min_retention_days {
            match min_days {
                Some(min) if days < min => failed = true,
                Some(_) => {}
                None => undecided = true,
            }
        }
    }
    if let Some(seconds) = sinks.min_retention_seconds {
        match min_seconds {
            _ if seconds == 0 => failed = true,
            Some(min) if seconds < min => failed = true,
            Some(_) => {}
            None => undecided = true,
        }
    }

    if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    }
}

pub(super) fn judge_logging_bucket_and_sink_immutability(judged: &Judged<'_>) -> Option<Outcome> {
    match parse_judged::<LogProtectionInputs>(judged, PARAMETERS[PARAMETERS_INDEX].parameters)? {
        JudgedPayload::Unreadable(_) => Some(Outcome::InsufficientEvidence),
        JudgedPayload::Evaluated(inputs) => inputs
            .consistent(&judged.settings)
            .then(|| log_protection_outcome(&inputs, &judged.settings)),
    }
}

/// The bucket ID at the end of `projects/<p>/locations/<l>/buckets/<id>`.
fn log_bucket_id(bucket: &Value) -> Option<&str> {
    bucket["name"]
        .as_str()?
        .rsplit_once("/buckets/")
        .map(|(_, id)| id)
}

fn log_bucket_location(bucket: &Value) -> &str {
    bucket["name"]
        .as_str()
        .and_then(|name| name.split("/locations/").nth(1))
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("unknown location")
}

fn retention_days(bucket: &Value) -> Option<u32> {
    match &bucket["retentionDays"] {
        Value::Number(number) => number.as_u64().and_then(|days| u32::try_from(days).ok()),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// The Cloud Storage bucket a sink exports to, from `storage.googleapis.com/<bucket>`.
fn storage_sink_bucket(sink: &Value) -> Option<String> {
    sink["destination"]
        .as_str()?
        .trim()
        .strip_prefix("storage.googleapis.com/")
        .map(|rest| rest.trim_end_matches('/'))
        .filter(|bucket| !bucket.is_empty())
        .and_then(normalize_token_lower)
}

/// `(scope, role, member)` for every log administration grant in one allow policy.
fn log_admin_grants(scope: &str, policy: &Value) -> Vec<(String, String, String)> {
    let mut grants = Vec::new();
    for binding in policy["bindings"].as_array().into_iter().flatten() {
        let Some(role) = binding["role"].as_str() else {
            continue;
        };
        if !normalize_token_lower(role).is_some_and(|role| LOG_ADMIN_ROLES.contains(&role.as_str()))
        {
            continue;
        }
        for member in binding["members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            grants.push((
                scope.to_owned(),
                role.trim().to_owned(),
                member.trim().to_owned(),
            ));
        }
    }
    grants
}

/// Google-managed service agents act for Google services and are not operator principals.
fn is_google_service_agent(principal: &str) -> bool {
    principal.starts_with("serviceaccount:")
        && (principal.ends_with(".iam.gserviceaccount.com") && principal.contains("@gcp-sa-")
            || principal.ends_with("@cloudservices.gserviceaccount.com"))
}

pub(super) fn logging_bucket_and_sink_immutability(
    snapshot: &Snapshot,
    settings: &Settings,
) -> RuleEvaluation {
    let mut resources = super::Resources::default();
    let named = settings.names(LOG_BUCKETS.key);
    let approved = settings.names(APPROVED_LOG_ADMIN_PRINCIPALS.key);
    let min_days = settings.days(MIN_LOG_RETENTION_DAYS.key);
    let mut facts = Vec::new();
    let mut gaps: Vec<SourceError> = Vec::new();

    // Named Cloud Logging buckets.
    let bucket_gaps = snapshot.log_buckets.gaps.clone();
    let mut log_buckets = Vec::new();
    let ids: BTreeSet<&str> = named.iter().flatten().map(String::as_str).collect();
    if !ids.is_empty() {
        push_unique_gaps(&mut gaps, &bucket_gaps);
        facts.extend(prefixed(gap_facts(BUCKETS_SOURCE, &bucket_gaps), "buckets"));
    }
    for (index, id) in ids.iter().enumerate() {
        let mut record = LogBucketRecord {
            id: (*id).to_owned(),
            found: 0,
            unprotected: 0,
            unreadable: 0,
            min_retention_days: None,
        };
        for (location_index, bucket) in listed(&snapshot.log_buckets)
            .filter(|bucket| log_bucket_id(bucket) == Some(*id))
            .enumerate()
        {
            record.found += 1;
            let location = log_bucket_location(bucket);
            let key = format!("log-bucket-{index}-{location_index}");
            let state = bucket["lifecycleState"].as_str().map(str::trim);
            let (locked, days) = if *id == REQUIRED_BUCKET {
                (Some(true), Some(REQUIRED_BUCKET_RETENTION_DAYS))
            } else {
                // `locked` is a proto3 bool: an unlocked bucket may omit it.
                let locked = match &bucket["locked"] {
                    Value::Bool(locked) => Some(*locked),
                    Value::Null => Some(false),
                    _ => None,
                };
                (locked, retention_days(bucket))
            };
            let (label, detail) = match (state, locked, days) {
                (Some("ACTIVE"), Some(true), Some(days)) => {
                    record.min_retention_days =
                        Some(record.min_retention_days.map_or(days, |min| min.min(days)));
                    match min_days {
                        Some(min) if days < u32::from(min) => {
                            resources.nested(
                                &snapshot.project,
                                &["locations", "buckets"],
                                bucket["name"].as_str(),
                            );
                            (
                                "Log retention too short",
                                format!(
                                    "Log bucket {id} in {location} is locked but keeps logs for {days} days, under the {min}-day minimum."
                                ),
                            )
                        }
                        _ => (
                            "Locked log bucket",
                            format!(
                                "Log bucket {id} in {location} is locked and keeps logs for {days} days."
                            ),
                        ),
                    }
                }
                (Some(state), _, _) if state != "ACTIVE" => {
                    record.unprotected += 1;
                    resources.nested(
                        &snapshot.project,
                        &["locations", "buckets"],
                        bucket["name"].as_str(),
                    );
                    (
                        "Log bucket not active",
                        format!("Log bucket {id} in {location} is in state {state}."),
                    )
                }
                (_, Some(false), _) => {
                    record.unprotected += 1;
                    resources.nested(
                        &snapshot.project,
                        &["locations", "buckets"],
                        bucket["name"].as_str(),
                    );
                    (
                        "Log bucket not locked",
                        format!(
                            "Log bucket {id} in {location} is not locked, so its retention can be shortened or the bucket deleted."
                        ),
                    )
                }
                _ => {
                    record.unreadable += 1;
                    (
                        "Log bucket lock unreadable",
                        format!(
                            "Cloud Logging did not report the state, lock, or retention of log bucket {id} in {location}."
                        ),
                    )
                }
            };
            facts.push(Fact {
                key,
                label,
                detail,
                source: BUCKETS_SOURCE,
            });
        }
        if record.found == 0 || record.unreadable > 0 {
            resources.unknown();
        }
        if record.found == 0 {
            facts.push(Fact {
                key: format!("log-bucket-missing-{index}"),
                label: if bucket_gaps.is_empty() {
                    "Log bucket not found"
                } else {
                    "Log bucket not read"
                },
                detail: if bucket_gaps.is_empty() {
                    format!("The project has no log bucket named {id}.")
                } else {
                    format!(
                        "Log bucket {id} was not found, and the bucket list was not read in full."
                    )
                },
                source: BUCKETS_SOURCE,
            });
        }
        log_buckets.push(record);
    }

    // Enabled sinks that export to Cloud Storage.
    let sink_gaps = snapshot.logging_sinks.gaps.clone();
    push_unique_gaps(&mut gaps, &sink_gaps);
    facts.extend(prefixed(gap_facts(SINKS_SOURCE, &sink_gaps), "sinks"));
    let sink_targets: BTreeSet<String> = listed(&snapshot.logging_sinks)
        .filter(|sink| sink["disabled"] != Value::Bool(true))
        .filter_map(storage_sink_bucket)
        .collect();
    let mut sink_buckets = SinkBuckets::default();
    if !sink_targets.is_empty() {
        let storage_gaps = snapshot.buckets.gaps.clone();
        push_unique_gaps(&mut gaps, &storage_gaps);
        facts.extend(prefixed(
            gap_facts(STORAGE_SOURCE, &storage_gaps),
            "storage",
        ));
        for (index, target) in sink_targets.iter().enumerate() {
            let bucket = listed(&snapshot.buckets).find(|bucket| {
                bucket["name"]
                    .as_str()
                    .and_then(normalize_token_lower)
                    .as_deref()
                    == Some(target.as_str())
            });
            let (label, detail) = match bucket {
                None => {
                    sink_buckets.outside_project += 1;
                    (
                        "Sink bucket outside the project",
                        format!(
                            "A log sink exports to Cloud Storage bucket {target}, which the project's bucket list does not hold, so its lock was not read."
                        ),
                    )
                }
                Some(bucket) => {
                    let policy = &bucket["retentionPolicy"];
                    let retention = parse_retention_seconds(&policy["retentionPeriod"]);
                    if !policy.is_object() || policy["isLocked"] != Value::Bool(true) {
                        sink_buckets.unlocked += 1;
                        resources.child(&snapshot.project, "buckets", Some(target));
                        (
                            "Sink bucket not locked",
                            format!(
                                "Log sink bucket {target} has no locked retention policy, so exported logs can be deleted."
                            ),
                        )
                    } else if let Some(seconds) = retention {
                        sink_buckets.locked += 1;
                        sink_buckets.min_retention_seconds = Some(
                            sink_buckets
                                .min_retention_seconds
                                .map_or(seconds, |min| min.min(seconds)),
                        );
                        let short = min_days
                            .and_then(|days| days_to_seconds(i64::from(days)))
                            .is_some_and(|min| seconds < min);
                        if seconds == 0 || short {
                            resources.child(&snapshot.project, "buckets", Some(target));
                            (
                                "Sink bucket retention too short",
                                format!(
                                    "Log sink bucket {target} is locked but keeps objects for {} days.",
                                    seconds / 86_400
                                ),
                            )
                        } else {
                            (
                                "Locked sink bucket",
                                format!(
                                    "Log sink bucket {target} has a locked retention policy of {} days.",
                                    seconds / 86_400
                                ),
                            )
                        }
                    } else {
                        sink_buckets.unreadable += 1;
                        (
                            "Sink bucket retention unreadable",
                            format!(
                                "Log sink bucket {target} is locked, but its retention period could not be read."
                            ),
                        )
                    }
                }
            };
            facts.push(Fact {
                key: format!("sink-bucket-{index}"),
                label,
                detail,
                source: STORAGE_SOURCE,
            });
        }
    }

    // Log administration roles on the project and above it.
    let mut grants = Vec::new();
    let mut iam_gaps: Vec<SourceError> = Vec::new();
    match &snapshot.iam_policy {
        Ok(policy) => grants.extend(log_admin_grants("the project", policy)),
        Err(error) => push_unique_gaps(&mut iam_gaps, &[*error]),
    }
    match &snapshot.inherited_policies {
        Some(inherited) => {
            for InheritedPolicy { resource, policy } in inherited {
                match policy {
                    Ok(policy) => grants.extend(log_admin_grants(resource, policy)),
                    Err(error) => push_unique_gaps(&mut iam_gaps, &[*error]),
                }
            }
        }
        None => facts.push(Fact {
            key: "inherited-not-read".to_owned(),
            label: "Inherited roles not read",
            detail: "Roles granted on a folder or the organization above the project were not read: with a list of projects the connector reads only each project's own allow policy.".to_owned(),
            source: IAM_SOURCE,
        }),
    }
    let iam_read = iam_gaps.is_empty();
    push_unique_gaps(&mut gaps, &iam_gaps);
    facts.extend(prefixed(gap_facts(IAM_SOURCE, &iam_gaps), "iam"));
    let approved_unset = approved.is_none();
    let approved: Option<BTreeSet<String>> = approved.map(|names| {
        names
            .iter()
            .filter_map(|name| normalize_iam_principal(name))
            .collect()
    });
    let mut public_admin = false;
    let mut unapproved = BTreeSet::new();
    for (index, (scope, role, member)) in grants.into_iter().enumerate() {
        let Some(principal) = normalize_iam_principal(&member) else {
            continue;
        };
        if is_google_service_agent(&principal) {
            continue;
        }
        if matches!(principal.as_str(), "allusers" | "allauthenticatedusers") {
            public_admin = true;
            facts.push(Fact {
                key: format!("public-log-admin-{index}"),
                label: "Public log administration grant",
                detail: format!("{member} holds {role} on {scope}."),
                source: IAM_SOURCE,
            });
            continue;
        }
        if let Some(approved) = &approved
            && !approved.contains(&principal)
        {
            facts.push(Fact {
                key: format!("unapproved-log-admin-{index}"),
                label: "Unapproved log administrator",
                detail: format!(
                    "{member} holds {role} on {scope} and is not an approved log administrator."
                ),
                source: IAM_SOURCE,
            });
            resources.principal(&snapshot.project, &member);
            unapproved.insert(principal);
        }
    }

    let inputs = LogProtectionInputs {
        buckets_read: bucket_gaps.is_empty(),
        log_buckets,
        sinks_read: sink_gaps.is_empty(),
        sink_buckets,
        iam_read,
        public_admin,
        unapproved_admins: unapproved.len(),
    };
    if public_admin || !iam_read || sink_buckets.unreadable > 0 || sink_buckets.outside_project > 0
    {
        resources.unknown();
    }
    let outcome = log_protection_outcome(&inputs, settings);

    let mut blocking = Vec::new();
    if outcome != Outcome::Passed {
        let retention_needed = inputs
            .log_buckets
            .iter()
            .any(|bucket| bucket.min_retention_days.is_some())
            || inputs.sink_buckets.locked > 0;
        for (parameter, unset) in [
            (&LOG_BUCKETS, named.is_none()),
            (
                &MIN_LOG_RETENTION_DAYS,
                min_days.is_none() && retention_needed,
            ),
            (&APPROVED_LOG_ADMIN_PRINCIPALS, approved_unset),
        ] {
            if unset {
                blocking.push(parameter.key);
                facts.push(Fact {
                    key: format!("missing-{}", parameter.key),
                    label: "Log protection setting unset",
                    detail: test_settings::missing_setting_detail(parameter),
                    source: LOG_PROTECTION_SOURCE,
                });
            }
        }
    }
    let observed_any = !snapshot.log_buckets.items.is_empty()
        || !snapshot.logging_sinks.items.is_empty()
        || snapshot.iam_policy.is_ok();
    with_setting_not_set(
        finalize_judged(outcome, observed_any, &gaps, facts, settings, &inputs)
            .with_resources(resources),
        blocking,
        observed_any,
    )
}

/// Keys gap rows by the listing they belong to, so rows of several listings stay distinct.
fn prefixed(facts: Vec<Fact>, prefix: &str) -> impl Iterator<Item = Fact> + '_ {
    facts.into_iter().map(move |fact| Fact {
        key: format!("{prefix}-{}", fact.key),
        ..fact
    })
}

#[cfg(test)]
mod tests;
