//! `aws-cloudtrail-log-protection@1` (IAN-496, `ISM-1815` / SOC 2 `CC6.1`, `CC7.2` / ISO 27001
//! `A.8.2`, `A.8.15` / GDPR `ART-32`):
//!
//! Verifies per selected Region that every active covering CloudTrail trail:
//! 1. Enables cryptographic log file validation (`LogFileValidationEnabled = true`).
//! 2. Delivers to a non-public S3 bucket with Versioning `Enabled`, full Block Public Access,
//!    non-public policy status, and no public or destructive unapproved bucket policy statements.
//! 3. Enables S3 Object Lock with `DefaultRetention` in `COMPLIANCE` mode (explicitly rejecting
//!    `GOVERNANCE` mode) meeting the operator's `min_retention_days`.
//! 4. Restricts CloudTrail and log-bucket modification/deletion IAM permissions to
//!    `approved_log_admin_principals`.

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::Instant;

use super::{
    Evaluation, Gap, RegionVerdict, RegionalTrails, all_pages, by, fact,
    iam::Authorizations,
    log_iam_guard::{
        CLOUDTRAIL_TAMPER_ACTIONS, ProtectedResourceArn, ProtectedScope, S3_BUCKET_TAMPER_ACTIONS,
        S3_OBJECT_TAMPER_ACTIONS, analyze_iam_log_tampering,
        analyze_s3_bucket_policy_destructive_allows, aws_partition,
    },
    policy::{global_exposure, statements as resource_statements},
    regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::{normalize_token, s3_retention_days_checked},
        essential_eight_settings::{
            CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS, CLOUDTRAIL_MIN_RETENTION_DAYS,
            CloudTrailLogProtectionInputs, RecordedIamLogHolder, RecordedVaultAllow,
            cloudtrail_log_protection_outcome, iam_principal_is_approved, to_judged_value,
        },
        source::{
            CallError, PublicAccessBlock, S3BucketPolicyRead, S3BucketPolicyStatusRead,
            S3BucketPublicAccessBlockRead, S3BucketVersioningRead, S3ObjectLockRead, Source, Trail,
            TrailStatus,
        },
    },
    connector_contract::Outcome,
    test_settings::{self, Settings},
};

const DESCRIBE_TRAILS_CALL: &str = "CloudTrail DescribeTrails";
const TRAIL_STATUS_CALL: &str = "CloudTrail GetTrailStatus";
const S3_LIST_BUCKETS_CALL: &str = "S3 ListAllMyBuckets";
const S3_OBJECT_LOCK_CALL: &str = "S3 GetBucketObjectLockConfiguration";
const S3_VERSIONING_CALL: &str = "S3 GetBucketVersioning";
const S3_PUBLIC_ACCESS_BLOCK_CALL: &str = "S3 GetPublicAccessBlock";
const S3_POLICY_STATUS_CALL: &str = "S3 GetBucketPolicyStatus";
const S3_POLICY_CALL: &str = "S3 GetBucketPolicy";
const IAM_AUTH_CALL: &str = "IAM GetAccountAuthorizationDetails";
const EVIDENCE_SOURCE: &str = "AWS CloudTrail DescribeTrails and GetTrailStatus, S3 ListAllMyBuckets, GetBucketObjectLockConfiguration, GetBucketVersioning, GetPublicAccessBlock, GetBucketPolicyStatus and GetBucketPolicy, and IAM GetAccountAuthorizationDetails";

struct BucketAssessment {
    bucket: String,
    partition: &'static str,
    unconditional_failures: Vec<String>,
    retention_failures: Vec<String>,
    policy_auth_failures: Vec<String>,
    unproven: Vec<String>,
    gaps: Vec<Gap>,
    min_compliance_retention_days: Option<i64>,
    recorded_allows: Vec<RecordedVaultAllow>,
    summary: String,
}

fn format_bpa(bpa: PublicAccessBlock) -> String {
    format!(
        "BlockPublicAcls={}, IgnorePublicAcls={}, BlockPublicPolicy={}, RestrictPublicBuckets={}",
        bpa.block_public_acls,
        bpa.ignore_public_acls,
        bpa.block_public_policy,
        bpa.restrict_public_buckets
    )
}

fn bucket_gap(call: &str, bucket: &str, cross_account: bool, error: CallError) -> Gap {
    let subject = if cross_account {
        format!("cross-account S3 bucket {bucket}")
    } else {
        format!("S3 bucket {bucket}")
    };
    Gap::call_for(call, &subject, error)
}

#[allow(clippy::too_many_arguments)]
async fn assess_log_bucket<S: Source>(
    source: &S,
    bucket: &str,
    bucket_region: Option<&str>,
    cross_account: bool,
    min_retention_days: Option<u16>,
    account_id: &str,
    approved_admins: Option<&BTreeSet<String>>,
    deadline: Instant,
) -> BucketAssessment {
    let partition = aws_partition(bucket_region.unwrap_or("us-east-1"));
    let mut unconditional_failures = Vec::new();
    let mut retention_failures = Vec::new();
    let mut policy_auth_failures = Vec::new();
    let mut unproven = Vec::new();
    let mut gaps = Vec::new();
    let mut min_compliance_retention_days: Option<i64> = None;
    let mut recorded_allows: Vec<RecordedVaultAllow> = Vec::new();

    // 1. S3 Object Lock configuration (must be Enabled + COMPLIANCE meeting min_retention_days).
    let (lock_enabled_desc, retention_desc) = match by(
        deadline,
        source.s3_object_lock(bucket, bucket_region),
    )
    .await
    {
        Err(error) => {
            gaps.push(bucket_gap(
                S3_OBJECT_LOCK_CALL,
                bucket,
                cross_account,
                error,
            ));
            ("unread".to_owned(), "unread".to_owned())
        }
        Ok(S3ObjectLockRead::BucketNotFound) => {
            unproven.push(format!(
                "S3 bucket {bucket} returned NoSuchBucket when reading Object Lock configuration."
            ));
            ("bucket_not_found".to_owned(), "unknown".to_owned())
        }
        Ok(S3ObjectLockRead::NotConfigured) => {
            unconditional_failures.push(format!(
                "S3 bucket {bucket} does not have Object Lock configured (COMPLIANCE mode required)."
            ));
            ("NotConfigured".to_owned(), "none".to_owned())
        }
        Ok(S3ObjectLockRead::Configured(lock)) => {
            let enabled_raw = lock.enabled.as_deref().unwrap_or("missing");
            let enabled_norm = lock.enabled.as_deref().map(normalize_token);
            match enabled_norm.as_deref() {
                Some("enabled") => {}
                Some(other) => unconditional_failures.push(format!(
                    "S3 bucket {bucket} reports ObjectLockEnabled={other} instead of Enabled."
                )),
                None => unproven.push(format!(
                    "S3 GetBucketObjectLockConfiguration for bucket {bucket} omitted ObjectLockEnabled."
                )),
            }

            let mode_norm = lock.mode.as_deref().map(normalize_token);
            let ret_text = match (lock.mode.as_deref(), lock.days, lock.years) {
                (Some(mode), Some(d), None) => format!("{mode}/{d}d"),
                (Some(mode), None, Some(y)) => format!("{mode}/{y}y"),
                (Some(mode), None, None) => format!("{mode}/no-period"),
                (Some(mode), Some(d), Some(y)) => format!("{mode}/{d}d+{y}y"),
                (None, _, _) => "none".to_owned(),
            };
            match mode_norm.as_deref() {
                Some("compliance") => match s3_retention_days_checked(lock.days, lock.years) {
                    Some(actual_days) => {
                        min_compliance_retention_days = Some(actual_days);
                        if let Some(required_days) = min_retention_days
                            && actual_days < i64::from(required_days)
                        {
                            retention_failures.push(format!(
                                "S3 bucket {bucket} Object Lock COMPLIANCE retention is {actual_days} days, below configured minimum {required_days} days."
                            ));
                        }
                    }
                    None => unconditional_failures.push(format!(
                        "S3 bucket {bucket} has Object Lock COMPLIANCE mode without a valid positive default retention period."
                    )),
                },
                Some("governance") => unconditional_failures.push(format!(
                    "S3 bucket {bucket} uses Object Lock GOVERNANCE mode, which principals holding s3:BypassGovernanceRetention can override; COMPLIANCE mode is required."
                )),
                Some(other) => unproven.push(format!(
                    "S3 bucket {bucket} reported undocumented Object Lock DefaultRetention mode '{other}'."
                )),
                None => unconditional_failures.push(format!(
                    "S3 bucket {bucket} has Object Lock enabled without a DefaultRetention rule in COMPLIANCE mode."
                )),
            }
            (enabled_raw.to_owned(), ret_text)
        }
    };

    // 2. S3 Bucket Versioning (must be Status == Enabled).
    let (versioning_desc, mfa_delete_desc) =
        match by(deadline, source.s3_bucket_versioning(bucket, bucket_region)).await {
            Err(error) => {
                gaps.push(bucket_gap(S3_VERSIONING_CALL, bucket, cross_account, error));
                ("unread".to_owned(), "unread".to_owned())
            }
            Ok(S3BucketVersioningRead::BucketNotFound) => {
                unproven.push(format!(
                    "S3 bucket {bucket} returned NoSuchBucket when reading versioning status."
                ));
                ("bucket_not_found".to_owned(), "unknown".to_owned())
            }
            Ok(S3BucketVersioningRead::Configured(v)) => {
                let status_norm = v.status.as_deref().map(normalize_token);
                if status_norm.as_deref() != Some("enabled") {
                    unconditional_failures.push(format!(
                        "S3 bucket {bucket} versioning status is {} instead of Enabled.",
                        v.status.as_deref().unwrap_or("not enabled")
                    ));
                }
                (
                    v.status.unwrap_or_else(|| "Disabled".to_owned()),
                    v.mfa_delete.unwrap_or_else(|| "Disabled".to_owned()),
                )
            }
        };

    // 3. S3 Bucket Block Public Access (all 4 flags must be true).
    let bpa_desc = match by(
        deadline,
        source.s3_bucket_public_access_block(bucket, bucket_region),
    )
    .await
    {
        Err(error) => {
            gaps.push(bucket_gap(
                S3_PUBLIC_ACCESS_BLOCK_CALL,
                bucket,
                cross_account,
                error,
            ));
            "unread".to_owned()
        }
        Ok(S3BucketPublicAccessBlockRead::BucketNotFound) => {
            unproven.push(format!(
                "S3 bucket {bucket} returned NoSuchBucket when reading Block Public Access."
            ));
            "bucket_not_found".to_owned()
        }
        Ok(S3BucketPublicAccessBlockRead::NotConfigured) => {
            unconditional_failures.push(format!(
                "S3 bucket {bucket} has no bucket-level Block Public Access configuration."
            ));
            "NotConfigured".to_owned()
        }
        Ok(S3BucketPublicAccessBlockRead::Configured(bpa)) => {
            let all_on = bpa.block_public_acls
                && bpa.ignore_public_acls
                && bpa.block_public_policy
                && bpa.restrict_public_buckets;
            if !all_on {
                unconditional_failures.push(format!(
                    "S3 bucket {bucket} does not enable all four Block Public Access settings ({}).",
                    format_bpa(bpa)
                ));
            }
            format_bpa(bpa)
        }
    };

    // 4. S3 Bucket Policy Status (IsPublic must be false or NoPolicy).
    let is_public_desc = match by(
        deadline,
        source.s3_bucket_policy_status(bucket, bucket_region),
    )
    .await
    {
        Err(error) => {
            gaps.push(bucket_gap(
                S3_POLICY_STATUS_CALL,
                bucket,
                cross_account,
                error,
            ));
            "unread".to_owned()
        }
        Ok(S3BucketPolicyStatusRead::BucketNotFound) => {
            unproven.push(format!(
                "S3 bucket {bucket} returned NoSuchBucket when reading policy status."
            ));
            "bucket_not_found".to_owned()
        }
        Ok(S3BucketPolicyStatusRead::NoPolicy) => "false (no policy)".to_owned(),
        Ok(S3BucketPolicyStatusRead::Status { is_public }) => {
            if is_public {
                unconditional_failures.push(format!(
                    "S3 bucket {bucket} policy status reports IsPublic=true."
                ));
            }
            is_public.to_string()
        }
    };

    // 5. S3 Bucket Policy (no public exposure and no unapproved destructive/tamper Allow).
    match by(deadline, source.s3_bucket_policy(bucket, bucket_region)).await {
        Err(error) => {
            gaps.push(bucket_gap(S3_POLICY_CALL, bucket, cross_account, error));
        }
        Ok(S3BucketPolicyRead::BucketNotFound) => {
            unproven.push(format!(
                "S3 bucket {bucket} returned NoSuchBucket when reading bucket policy."
            ));
        }
        Ok(S3BucketPolicyRead::NoPolicy) => {}
        Ok(S3BucketPolicyRead::Policy(doc)) => {
            let parsed_public = resource_statements(&doc);
            let parsed_destructive = analyze_s3_bucket_policy_destructive_allows(
                &doc,
                bucket,
                partition,
                account_id,
                approved_admins,
            );
            match (parsed_public, parsed_destructive) {
                (Some(stmts), Some(guard)) => {
                    let exp = global_exposure(&stmts);
                    if !exp.public.is_empty() {
                        unconditional_failures.push(format!(
                            "S3 bucket {bucket} policy grants public access ({}).",
                            exp.public.join("; ")
                        ));
                    }
                    if !exp.unjudged.is_empty() {
                        unproven.push(format!(
                            "S3 bucket {bucket} policy has an unjudged public-access condition ({}).",
                            exp.unjudged.join("; ")
                        ));
                    }
                    for finding in guard.unauthorized {
                        policy_auth_failures.push(format!("S3 bucket {bucket} policy {finding}."));
                    }
                    for finding in guard.unjudged {
                        unproven.push(format!("S3 bucket {bucket} policy {finding}."));
                    }
                    recorded_allows = guard.recorded_allows;
                }
                _ => {
                    gaps.push(Gap::unreadable_for(
                        S3_POLICY_CALL,
                        format!(
                            "{S3_POLICY_CALL} returned an unparseable bucket policy for S3 bucket {bucket}."
                        ),
                    ));
                }
            }
        }
    }

    let summary = format!(
        "bucket={bucket}, crossAccount={cross_account}, ObjectLockEnabled={lock_enabled_desc}, DefaultRetention={retention_desc}, Versioning={versioning_desc}, MfaDelete={mfa_delete_desc}, BlockPublicAccess=({bpa_desc}), IsPublic={is_public_desc}"
    );

    BucketAssessment {
        bucket: bucket.to_owned(),
        partition,
        unconditional_failures,
        retention_failures,
        policy_auth_failures,
        unproven,
        gaps,
        min_compliance_retention_days,
        recorded_allows,
        summary,
    }
}

/// Evaluates `aws-cloudtrail-log-protection@1` (`ISM-1815`) across all selected Regions.
pub(crate) async fn cloudtrail_log_protection<S: Source>(
    source: &S,
    trails_by_region: &RegionalTrails,
    authorizations: &Result<Authorizations, CallError>,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let account_id = source.account_id().to_owned();
    let min_retention_days = settings.days(CLOUDTRAIL_MIN_RETENTION_DAYS.key);
    let approved_set: Option<BTreeSet<String>> = settings
        .names(CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key)
        .map(|list| {
            list.into_iter()
                .map(|p| normalize_token(&p))
                .filter(|p| !p.is_empty())
                .collect()
        });

    let mut trail_status_cache: BTreeMap<String, Result<TrailStatus, CallError>> = BTreeMap::new();
    let mut active_trails_by_arn: BTreeMap<String, Trail> = BTreeMap::new();
    let mut any_list_error = false;
    let mut any_unproven = false;
    let mut observed_any = false;

    // Step 1: Read GetTrailStatus once per unique trail ARN across all listed Regions.
    for (region, trails_res) in trails_by_region {
        let Ok(trails) = trails_res else {
            any_list_error = true;
            continue;
        };
        observed_any = true;
        for trail in trails {
            if !trail_status_cache.contains_key(&trail.arn) {
                let status = by(deadline, source.trail_status(region, &trail.arn)).await;
                if status.is_err() {
                    any_list_error = true;
                }
                trail_status_cache.insert(trail.arn.clone(), status);
            }
            if let Some(Ok(status)) = trail_status_cache.get(&trail.arn)
                && status.logging
                && status.delivery_error.is_none()
            {
                active_trails_by_arn
                    .entry(trail.arn.clone())
                    .or_insert_with(|| trail.clone());
            }
        }
    }

    // Step 2: List account-owned S3 buckets once to determine bucket region and cross-account ownership.
    let (owned_buckets, s3_list_error) = if active_trails_by_arn.is_empty() {
        (BTreeMap::new(), None)
    } else {
        match by(deadline, all_pages(|token| source.s3_buckets(token))).await {
            Ok(buckets) => {
                observed_any = true;
                let map = buckets
                    .into_iter()
                    .map(|b| (normalize_token(&b.name), b.region))
                    .collect::<BTreeMap<_, _>>();
                (map, None)
            }
            Err(error) => {
                any_list_error = true;
                (BTreeMap::new(), Some(error))
            }
        }
    };

    // Step 3: Assess each unique destination S3 bucket once.
    let mut bucket_assessments: BTreeMap<String, BucketAssessment> = BTreeMap::new();
    for trail in active_trails_by_arn.values() {
        let Some(raw_bucket) = trail
            .s3_bucket_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let bucket_norm = normalize_token(raw_bucket);
        if bucket_assessments.contains_key(&bucket_norm) {
            continue;
        }
        let (cross_account, bucket_region) = match owned_buckets.get(&bucket_norm) {
            Some(region) => (
                false,
                region.as_deref().or(Some(trail.home_region.as_str())),
            ),
            None => (s3_list_error.is_none(), Some(trail.home_region.as_str())),
        };
        let assessment = assess_log_bucket(
            source,
            &bucket_norm,
            bucket_region,
            cross_account,
            min_retention_days,
            &account_id,
            approved_set.as_ref(),
            deadline,
        )
        .await;
        bucket_assessments.insert(bucket_norm, assessment);
    }

    // Step 4: Aggregate account-wide replay counters from unique active trails & unique buckets.
    let mut unconditional_failures: usize = 0;
    let mut min_compliance_retention_days: Option<i64> = None;
    let mut bucket_policy_allows: Vec<RecordedVaultAllow> = Vec::new();
    let mut trail_arns: Vec<ProtectedResourceArn> = Vec::new();

    for trail in active_trails_by_arn.values() {
        trail_arns.push(ProtectedResourceArn::Exact(trail.arn.clone()));
        match trail.log_file_validation_enabled {
            Some(true) => {}
            Some(false) => {
                unconditional_failures = unconditional_failures.saturating_add(1);
            }
            None => {
                any_unproven = true;
            }
        }
        if trail
            .s3_bucket_name
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            any_unproven = true;
        }
    }

    let mut bucket_exact_arns: Vec<ProtectedResourceArn> = Vec::new();
    let mut bucket_object_prefixes: Vec<ProtectedResourceArn> = Vec::new();
    for assessment in bucket_assessments.values() {
        bucket_exact_arns.push(ProtectedResourceArn::Exact(format!(
            "arn:{}:s3:::{}",
            assessment.partition, assessment.bucket
        )));
        bucket_object_prefixes.push(ProtectedResourceArn::Prefix(format!(
            "arn:{}:s3:::{}/",
            assessment.partition, assessment.bucket
        )));
        if !assessment.unconditional_failures.is_empty() {
            unconditional_failures =
                unconditional_failures.saturating_add(assessment.unconditional_failures.len());
        }
        if !assessment.unproven.is_empty() {
            any_unproven = true;
        }
        if !assessment.gaps.is_empty() {
            any_list_error = true;
        }
        if let Some(days) = assessment.min_compliance_retention_days {
            min_compliance_retention_days = Some(match min_compliance_retention_days {
                Some(current) => current.min(days),
                None => days,
            });
        }
        bucket_policy_allows.extend(assessment.recorded_allows.iter().cloned());
    }

    // Step 5: Build per-Region verdicts with complete trail + bucket evidence.
    let mut verdicts: Vec<(String, RegionVerdict)> = Vec::with_capacity(trails_by_region.len());
    for (region, trails_res) in trails_by_region {
        let trails = match trails_res {
            Err(error) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, DESCRIBE_TRAILS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(trails) => trails,
        };

        let mut failures: Vec<String> = Vec::new();
        let mut unproven: Vec<String> = Vec::new();
        let mut gaps: Vec<Gap> = Vec::new();
        let mut info: Vec<String> = Vec::new();
        let mut region_active_trails: usize = 0;
        let mut inactive_names: Vec<String> = Vec::new();

        if let Some(error) = s3_list_error {
            gaps.push(Gap::call(S3_LIST_BUCKETS_CALL, error));
        }

        let mut seen_region_trails: BTreeSet<String> = BTreeSet::new();
        for trail in trails {
            if !seen_region_trails.insert(trail.arn.clone()) {
                continue;
            }
            match trail_status_cache.get(&trail.arn) {
                Some(Err(error)) => {
                    gaps.push(Gap::call_for(
                        TRAIL_STATUS_CALL,
                        &format!("trail {} ({})", trail.name, trail.arn),
                        *error,
                    ));
                    continue;
                }
                Some(Ok(status)) => {
                    if !status.logging || status.delivery_error.is_some() {
                        let reason = if !status.logging {
                            "logging stopped".to_owned()
                        } else {
                            format!(
                                "delivery error: {}",
                                status.delivery_error.as_deref().unwrap_or("unknown")
                            )
                        };
                        inactive_names.push(format!("{} ({reason})", trail.name));
                        continue;
                    }
                }
                None => {
                    any_unproven = true;
                    unproven.push(format!(
                        "CloudTrail GetTrailStatus was not evaluated for trail {} ({}).",
                        trail.name, trail.arn
                    ));
                    continue;
                }
            }

            region_active_trails = region_active_trails.saturating_add(1);

            match trail.log_file_validation_enabled {
                Some(true) => {}
                Some(false) => failures.push(format!(
                    "Trail {} ({}) has LogFileValidationEnabled=false.",
                    trail.name, trail.arn
                )),
                None => unproven.push(format!(
                    "Trail {} ({}) omitted LogFileValidationEnabled in DescribeTrails.",
                    trail.name, trail.arn
                )),
            }

            let bucket_summary = match trail
                .s3_bucket_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                None => {
                    unproven.push(format!(
                        "Trail {} ({}) omitted S3BucketName in DescribeTrails.",
                        trail.name, trail.arn
                    ));
                    "bucket=missing".to_owned()
                }
                Some(raw_bucket) => {
                    let bucket_norm = normalize_token(raw_bucket);
                    if let Some(assessment) = bucket_assessments.get(&bucket_norm) {
                        failures.extend(assessment.unconditional_failures.iter().cloned());
                        failures.extend(assessment.retention_failures.iter().cloned());
                        failures.extend(assessment.policy_auth_failures.iter().cloned());
                        unproven.extend(assessment.unproven.iter().cloned());
                        gaps.extend(assessment.gaps.iter().cloned());
                        assessment.summary.clone()
                    } else {
                        any_unproven = true;
                        unproven.push(format!(
                            "S3 bucket {bucket_norm} for trail {} could not be assessed.",
                            trail.name
                        ));
                        format!("bucket={bucket_norm} (unassessed)")
                    }
                }
            };

            info.push(format!(
                "Trail {} (TrailARN={}, LogFileValidationEnabled={}, S3BucketName={}, IsMultiRegionTrail={}, IsOrganizationTrail={}; {bucket_summary}).",
                trail.name,
                trail.arn,
                trail
                    .log_file_validation_enabled
                    .map_or("missing", |b| if b { "true" } else { "false" }),
                trail.s3_bucket_name.as_deref().unwrap_or("missing"),
                trail.multi_region,
                trail.organization,
            ));
        }

        if region_active_trails == 0 && gaps.is_empty() {
            any_unproven = true;
            if inactive_names.is_empty() {
                unproven.push(format!(
                    "No active covering CloudTrail trail found in Region {region}."
                ));
            } else {
                unproven.push(format!(
                    "No active covering CloudTrail trail is logging without delivery errors in Region {region} (inactive trails: {}).",
                    inactive_names.join(", ")
                ));
            }
        }

        verdicts.push((
            region.clone(),
            RegionVerdict::Detailed {
                failures,
                unproven,
                read: true,
                gaps,
                info,
            },
        ));
    }

    let mut eval = regional("CloudTrail log protection", EVIDENCE_SOURCE, verdicts);

    // Step 6: Evaluate IAM GetAccountAuthorizationDetails against protected trail & S3 bucket ARNs.
    let scopes = vec![
        ProtectedScope {
            actions: CLOUDTRAIL_TAMPER_ACTIONS,
            resources: trail_arns,
        },
        ProtectedScope {
            actions: S3_BUCKET_TAMPER_ACTIONS,
            resources: bucket_exact_arns,
        },
        ProtectedScope {
            actions: S3_OBJECT_TAMPER_ACTIONS,
            resources: bucket_object_prefixes,
        },
    ];

    let (iam_read, any_iam_policy_unread, iam_holders): (bool, bool, Vec<RecordedIamLogHolder>) =
        match authorizations {
            Err(error) => {
                eval.coverage = eval.coverage.and(observed_any, error.reason());
                eval.facts.push(fact(
                    "iam-log-admin-guard",
                    "IAM log administrator guard",
                    format!("{IAM_AUTH_CALL} {}.", error.describe()),
                    IAM_AUTH_CALL,
                ));
                (false, false, Vec::new())
            }
            Ok(authz) => {
                observed_any = true;
                let analysis = analyze_iam_log_tampering(authz, &scopes);
                let unread = !analysis.unread_policies.is_empty();
                let holders: Vec<RecordedIamLogHolder> =
                    analysis.holders.iter().map(|(h, _)| h.clone()).collect();
                if unread {
                    eval.coverage = eval.coverage.and(true, CallError::Unavailable.reason());
                }
                let detail = match &approved_set {
                    None => {
                        let mut parts = vec![format!(
                            "Observed {} IAM principal(s) holding CloudTrail or log-bucket modification/deletion permissions; awaiting approved_log_admin_principals setting.",
                            analysis.holders.len()
                        )];
                        if unread {
                            parts.push(format!(
                                "Unreadable IAM policies: {}.",
                                analysis.unread_policies.join(", ")
                            ));
                        }
                        parts.join(" ")
                    }
                    Some(approved) => {
                        let unapproved: Vec<&str> = analysis
                            .holders
                            .iter()
                            .filter(|(h, _)| {
                                !iam_principal_is_approved(&h.kind, &h.name, &account_id, approved)
                            })
                            .map(|(_, label)| label.as_str())
                            .collect();
                        let mut parts = Vec::new();
                        if !unapproved.is_empty() {
                            parts.push(format!(
                                "Unapproved IAM principals holding CloudTrail or log-bucket modification/deletion permissions: {}.",
                                unapproved.join(", ")
                            ));
                        } else {
                            parts.push(
                                "No IAM principal outside approved_log_admin_principals holds CloudTrail or log-bucket modification/deletion permissions."
                                    .to_owned(),
                            );
                        }
                        if unread {
                            parts.push(format!(
                                "Unreadable IAM policies prevented full IAM verification: {}.",
                                analysis.unread_policies.join(", ")
                            ));
                        }
                        parts.join(" ")
                    }
                };
                eval.facts.push(fact(
                    "iam-log-admin-guard",
                    "IAM log administrator guard",
                    detail,
                    IAM_AUTH_CALL,
                ));
                (true, unread, holders)
            }
        };

    // Step 7: Build judged inputs and synchronize live outcome with the offline replay judge.
    let active_trail_count = active_trails_by_arn.len();
    let inputs = CloudTrailLogProtectionInputs {
        account_id,
        region_count: trails_by_region.len(),
        active_trail_count,
        any_list_error,
        any_unproven,
        unconditional_failures,
        min_compliance_retention_days: if active_trail_count == 0 {
            None
        } else {
            min_compliance_retention_days
        },
        iam_read,
        any_iam_policy_unread,
        iam_holders,
        bucket_policy_allows,
    };

    eval.outcome = cloudtrail_log_protection_outcome(&inputs, settings);

    if min_retention_days.is_none() {
        eval.facts.push(fact(
            "min-retention-days",
            "Minimum CloudTrail log retention",
            test_settings::missing_setting_detail(&CLOUDTRAIL_MIN_RETENTION_DAYS),
            "Test settings",
        ));
        if eval.outcome == Outcome::InsufficientEvidence {
            eval = eval.setting_not_set(observed_any, [CLOUDTRAIL_MIN_RETENTION_DAYS.key]);
        }
    }

    if approved_set.is_none() {
        eval.facts.push(fact(
            "approved-log-admin-principals",
            "Approved log administrator principals",
            test_settings::missing_setting_detail(&CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS),
            "Test settings",
        ));
        if eval.outcome == Outcome::InsufficientEvidence {
            eval =
                eval.setting_not_set(observed_any, [CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key]);
        }
    }

    eval.with_judging(settings.clone(), to_judged_value(inputs))
}
