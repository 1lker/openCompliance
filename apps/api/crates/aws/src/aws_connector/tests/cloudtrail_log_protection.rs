//! Contract, fixture, and offline replay tests for `aws-cloudtrail-log-protection@1`
//! (`ISM-1815` / SOC 2 `CC6.1` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_BUCKET, CallError, CoverageReason, CoverageState, EU,
    EssentialEightSettings, Fake, Outcome, Page, PublicAccessBlock, RuleIdentity, S3Bucket,
    S3BucketPolicyRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
    S3BucketVersioning, S3BucketVersioningRead, S3ObjectLock, S3ObjectLockRead, Trail, TrailStatus,
    US, collect, details, eval_rule, healthy, inline, logging, managed, multi_region_trail,
    principal, regions, replayed, rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::{
        CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS, CLOUDTRAIL_MIN_RETENTION_DAYS,
        CloudTrailLogProtectionInputs, JudgedPayload,
    },
    connector_contract::{CheckResult, portable},
};

fn admin_arn() -> String {
    format!("arn:aws:iam::{ACCOUNT}:user/priya")
}

fn cloudtrail_settings() -> EssentialEightSettings {
    let admin = admin_arn();
    EssentialEightSettings::defaults()
        .with_cloudtrail_log_admin_principals(&[&admin])
        .with_cloudtrail_min_retention_days(90)
}

fn compliant_cloudtrail_delivery_policy(bucket: &str) -> String {
    format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "AWSCloudTrailAclCheck",
                    "Effect": "Allow",
                    "Principal": {{"Service": "cloudtrail.amazonaws.com"}},
                    "Action": "s3:GetBucketAcl",
                    "Resource": "arn:aws:s3:::{bucket}"
                }},
                {{
                    "Sid": "AWSCloudTrailWrite",
                    "Effect": "Allow",
                    "Principal": {{"Service": "cloudtrail.amazonaws.com"}},
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::{bucket}/AWSLogs/{ACCOUNT}/*",
                    "Condition": {{"StringEquals": {{"s3:x-amz-acl": "bucket-owner-full-control"}}}}
                }}
            ]
        }}"#
    )
}

fn cloudtrail_healthy() -> Fake {
    let mut fake = healthy();
    if let Some(Ok(buckets_page)) = fake.s3_buckets.get_mut(&None)
        && !buckets_page
            .items
            .iter()
            .any(|b| b.name == CLOUDTRAIL_BUCKET)
    {
        buckets_page.items.push(S3Bucket {
            name: CLOUDTRAIL_BUCKET.to_owned(),
            region: Some(US.to_owned()),
        });
    }
    fake.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(
            compliant_cloudtrail_delivery_policy(CLOUDTRAIL_BUCKET),
        )),
    );
    fake
}

async fn evaluated(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule(fake, settings, rules::CLOUDTRAIL_LOG_PROTECTION).await
}

fn replay_eval(
    fake: &Fake,
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> Outcome {
    super::replay_eval(fake, rule, eval, finished_at).expect("portable receipt must verify offline")
}

fn verify_portable_bundle(check: &CheckResult) -> portable::Verification {
    assert!(
        portable::fits("northwind", check),
        "exported aws-cloudtrail-log-protection receipt must fit portable::MAX_BYTES"
    );
    let bundle = portable::export("northwind", check).expect("bundle exports");
    let bytes = serde_json::to_vec(&bundle).expect("bundle serializes");
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "serialized bundle {} bytes exceeded portable::MAX_BYTES ({})",
        bytes.len(),
        portable::MAX_BYTES
    );
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    let verified = portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES)
        .expect("exported bundle must verify offline");
    assert_eq!(verified.outcome, check.outcome());
    verified
}

#[tokio::test]
async fn cloudtrail_log_protection_passes_on_compliant_trail_and_replays_offline() {
    let fake = cloudtrail_healthy();
    let settings = cloudtrail_settings();

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    assert!(eval.coverage.reasons().is_empty());

    let text = details(&eval);
    assert!(text.contains("TrailARN="), "{text}");
    assert!(text.contains("LogFileValidationEnabled=true"), "{text}");
    assert!(
        text.contains(&format!("S3BucketName={CLOUDTRAIL_BUCKET}")),
        "{text}"
    );
    assert!(text.contains("IsMultiRegionTrail=true"), "{text}");
    assert!(text.contains("IsOrganizationTrail=true"), "{text}");
    assert!(text.contains("ObjectLockEnabled=Enabled"), "{text}");
    assert!(text.contains("COMPLIANCE/365d"), "{text}");
    assert!(text.contains("Versioning=Enabled"), "{text}");
    assert!(text.contains("IsPublic=false"), "{text}");
    assert!(text.contains("crossAccount=false"), "{text}");

    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix,
        )
        .expect("portable receipt must verify offline")
        .outcome,
        Outcome::Passed
    );

    // Retention specified in Years (2 years = 730 days >= 365 days) also passes.
    let mut years_fake = cloudtrail_healthy();
    years_fake.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: None,
            years: Some(2),
        })),
    );
    let years_settings = settings.with_cloudtrail_min_retention_days(365);
    assert_eq!(
        settled_with(
            &years_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            &years_settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_fails_on_log_file_validation_false_and_unproven_when_omitted() {
    let settings = cloudtrail_settings();

    let mut disabled = cloudtrail_healthy();
    let mut trail = multi_region_trail();
    trail.log_file_validation_enabled = Some(false);
    for region in regions() {
        disabled.trails.insert(region, Ok(vec![trail.clone()]));
    }
    let (eval, finished_at) = evaluated(&disabled, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("LogFileValidationEnabled=false"));
    assert_eq!(
        replay_eval(
            &disabled,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    let mut omitted = cloudtrail_healthy();
    let mut trail = multi_region_trail();
    trail.log_file_validation_enabled = None;
    for region in regions() {
        omitted.trails.insert(region, Ok(vec![trail.clone()]));
    }
    let (eval, finished_at) = evaluated(&omitted, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(
            &omitted,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_rejects_governance_mode_missing_object_lock_and_short_retention()
{
    let settings = cloudtrail_settings();

    // GOVERNANCE mode must fail (bypassable via s3:BypassGovernanceRetention).
    let mut governance = cloudtrail_healthy();
    governance.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("GOVERNANCE".to_owned()),
            days: Some(365),
            years: None,
        })),
    );
    let (eval, finished_at) = evaluated(&governance, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(text.contains("GOVERNANCE"), "{text}");
    assert!(text.contains("s3:BypassGovernanceRetention"), "{text}");
    assert_eq!(
        replay_eval(
            &governance,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // Missing Object Lock must fail.
    let mut unlocked = cloudtrail_healthy();
    unlocked.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::NotConfigured),
    );
    let (eval, finished_at) = evaluated(&unlocked, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &unlocked,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // COMPLIANCE retention shorter than min_retention_days must fail.
    let mut short = cloudtrail_healthy();
    short.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: Some(30),
            years: None,
        })),
    );
    let (eval, finished_at) = evaluated(&short, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(&short, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_fails_on_unversioned_or_public_bucket() {
    let settings = cloudtrail_settings();

    // Versioning suspended -> Fail.
    let mut suspended = cloudtrail_healthy();
    suspended.s3_bucket_versioning.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketVersioningRead::Configured(S3BucketVersioning {
            status: Some("Suspended".to_owned()),
            mfa_delete: None,
        })),
    );
    assert_eq!(
        settled_with(&suspended, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::Failed
    );

    // Bucket BPA not configured -> Fail.
    let mut no_bpa = cloudtrail_healthy();
    no_bpa.s3_bucket_public_access_block.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::NotConfigured),
    );
    assert_eq!(
        settled_with(&no_bpa, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::Failed
    );

    // Bucket BPA partial (one flag false) -> Fail.
    let mut partial_bpa = cloudtrail_healthy();
    partial_bpa.s3_bucket_public_access_block.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPublicAccessBlockRead::Configured(
            PublicAccessBlock {
                block_public_acls: true,
                ignore_public_acls: true,
                block_public_policy: true,
                restrict_public_buckets: false,
            },
        )),
    );
    assert_eq!(
        settled_with(&partial_bpa, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::Failed
    );

    // Bucket Policy Status IsPublic=true -> Fail.
    let mut public_status = cloudtrail_healthy();
    public_status.s3_bucket_policy_status.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyStatusRead::Status { is_public: true }),
    );
    assert_eq!(
        settled_with(&public_status, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::Failed
    );

    // Bucket Policy granting public read -> Fail.
    let mut public_policy = cloudtrail_healthy();
    public_policy.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"}}]}}"#
        ))),
    );
    assert_eq!(
        settled_with(&public_policy, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_enforces_bucket_policy_and_iam_principal_guards() {
    let settings = cloudtrail_settings();

    // Bucket policy granting s3:DeleteObject* to unapproved role -> Fail.
    let mut bucket_delete = cloudtrail_healthy();
    bucket_delete.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"AllowDelete","Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:role/deploy"}},"Action":"s3:DeleteObject*","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"}}]}}"#
        ))),
    );
    let (eval, finished_at) = evaluated(&bucket_delete, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &bucket_delete,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // Bucket policy granting s3:PutBucketObjectLockConfiguration only to approved admin -> Pass.
    let mut approved_bucket_policy = cloudtrail_healthy();
    approved_bucket_policy.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:user/priya"}},"Action":"s3:PutBucketObjectLockConfiguration","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}"}}]}}"#
        ))),
    );
    assert_eq!(
        settled_with(
            &approved_bucket_policy,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            &settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Unapproved IAM role holding cloudtrail:StopLogging / DeleteTrail / UpdateTrail -> Fail.
    for action in [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
    ] {
        let mut fake = cloudtrail_healthy();
        if let Some(Ok(auth_page)) = fake.authorization.get_mut(&None) {
            auth_page.items.push(Authorization::Role(principal(
                "ops-tamper",
                &[],
                vec![inline(
                    "trail-admin",
                    &format!(
                        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"*"}}]}}"#
                    ),
                )],
            )));
        }
        let (eval, finished_at) = evaluated(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::Failed, "action {action} must fail");
        assert!(details(&eval).contains("role ops-tamper"));
        assert_eq!(
            replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
            Outcome::Failed
        );
    }

    // Unapproved IAM role holding s3:DeleteObject ONLY on an unrelated scratch bucket -> Pass.
    let mut unrelated_bucket_role = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = unrelated_bucket_role.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "scratch-cleaner",
            &[],
            vec![inline(
                "scratch-only",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::unrelated-scratch/*"}]}"#,
            )],
        )));
    }
    assert_eq!(
        settled_with(
            &unrelated_bucket_role,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            &settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // State::None (zero approved principals) fails when priya holds AdministratorAccess.
    let zero_admins = settings.with_no_cloudtrail_log_admin_principals();
    let fake = cloudtrail_healthy();
    let (eval, finished_at) = evaluated(&fake, &zero_admins).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_cross_account_bucket_403_yields_insufficient_evidence_naming_bucket()
 {
    const ARCHIVE_BUCKET: &str = "central-log-archive-999988887777";
    let settings = cloudtrail_settings();
    let mut fake = cloudtrail_healthy();

    let mut trail = multi_region_trail();
    trail.s3_bucket_name = Some(ARCHIVE_BUCKET.to_owned());
    for region in regions() {
        fake.trails.insert(region, Ok(vec![trail.clone()]));
    }
    // ARCHIVE_BUCKET is intentionally absent from ListAllMyBuckets (owned by log-archive account)
    // and returns 403 AccessDenied on bucket reads.
    fake.s3_object_lock
        .insert(ARCHIVE_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_versioning
        .insert(ARCHIVE_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_public_access_block
        .insert(ARCHIVE_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_policy_status
        .insert(ARCHIVE_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_policy
        .insert(ARCHIVE_BUCKET.to_owned(), Err(CallError::Denied));

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.coverage.state(), CoverageState::Partial);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let text = details(&eval);
    assert!(text.contains(ARCHIVE_BUCKET), "{text}");
    assert!(text.contains("cross-account"), "{text}");

    assert_eq!(
        replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_gaps_truncated_pagination_unset_settings_and_tamper_detection() {
    let settings = cloudtrail_settings();

    // 1. Missing active covering trail in one Region -> InsufficientEvidence naming the Region.
    let mut missing_region_trail = cloudtrail_healthy();
    missing_region_trail
        .trails
        .insert(US.to_owned(), Ok(Vec::new()));
    let (eval, finished_at) = evaluated(&missing_region_trail, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(details(&eval).contains(US));
    assert_eq!(
        replay_eval(
            &missing_region_trail,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 2. Stopped trail (no active covering trail anywhere) -> InsufficientEvidence (never Fail).
    let mut stopped = cloudtrail_healthy();
    stopped.status.insert(
        multi_region_trail().arn,
        Ok(TrailStatus {
            logging: false,
            delivery_error: None,
        }),
    );
    let (eval, finished_at) = evaluated(&stopped, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(
            &stopped,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 3. Truncated IAM GetAccountAuthorizationDetails pagination -> InsufficientEvidence.
    let mut truncated_iam = cloudtrail_healthy();
    let existing = truncated_iam
        .authorization
        .remove(&None)
        .unwrap()
        .unwrap()
        .items;
    truncated_iam.authorization.insert(
        None,
        Ok(Page {
            items: existing,
            next: Some("marker-page-2".to_owned()),
        }),
    );
    truncated_iam
        .authorization
        .insert(Some("marker-page-2".to_owned()), Err(CallError::Throttled));
    let (eval, finished_at) = evaluated(&truncated_iam, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.coverage.reasons().contains(&CoverageReason::RateLimit));
    assert_eq!(
        replay_eval(
            &truncated_iam,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 4. Unparseable bucket policy JSON -> InsufficientEvidence.
    let mut corrupt_policy = cloudtrail_healthy();
    corrupt_policy.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy("{invalid-json".to_owned())),
    );
    assert_eq!(
        settled_with(&corrupt_policy, rules::CLOUDTRAIL_LOG_PROTECTION, &settings)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // 5. Unset approved_log_admin_principals -> InsufficientEvidence + SettingNotSet.
    let unset_admins = EssentialEightSettings::defaults().with_cloudtrail_min_retention_days(90);
    let fake = cloudtrail_healthy();
    let (eval, finished_at) = evaluated(&fake, &unset_admins).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key]
    );
    assert_eq!(
        replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::InsufficientEvidence
    );

    // 6. Unset min_retention_days -> InsufficientEvidence + SettingNotSet.
    let unset_retention =
        EssentialEightSettings::defaults().with_cloudtrail_log_admin_principals(&[&admin_arn()]);
    let (eval, finished_at) = evaluated(&fake, &unset_retention).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CLOUDTRAIL_MIN_RETENTION_DAYS.key]
    );
    assert_eq!(
        replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::InsufficientEvidence
    );

    // 7. Denied DescribeTrails -> InsufficientEvidence + MissingPermission.
    let mut denied_trails = cloudtrail_healthy();
    denied_trails
        .trails
        .insert(EU.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled_with(&denied_trails, rules::CLOUDTRAIL_LOG_PROTECTION, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // 8. Offline replay rejects a receipt whose outcome was tampered from Failed to Passed.
    let mut failing = cloudtrail_healthy();
    failing.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::NotConfigured),
    );
    let (eval, finished_at) = evaluated(&failing, &settings).await;
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        eval,
        failing.now_utc,
        finished_at,
    );
    let mut tampered = serde_json::to_value(&check).unwrap();
    tampered["outcome"] = serde_json::Value::String("passed".to_owned());
    assert!(
        replayed(tampered, rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix).is_err(),
        "offline replay must reject a tampered outcome"
    );

    // 9. Regional active trail covering only one Region while other Region has a regional trail too.
    let mut two_regional = cloudtrail_healthy();
    let eu_trail = Trail {
        arn: format!("arn:aws:cloudtrail:{EU}:{ACCOUNT}:trail/eu-audit"),
        name: "eu-audit".to_owned(),
        home_region: EU.to_owned(),
        multi_region: false,
        organization: false,
        log_file_validation_enabled: Some(true),
        s3_bucket_name: Some(CLOUDTRAIL_BUCKET.to_owned()),
        cloudwatch_logs_log_group_arn: None,
    };
    let us_trail = Trail {
        arn: format!("arn:aws:cloudtrail:{US}:{ACCOUNT}:trail/us-audit"),
        name: "us-audit".to_owned(),
        home_region: US.to_owned(),
        multi_region: false,
        organization: false,
        log_file_validation_enabled: Some(true),
        s3_bucket_name: Some(CLOUDTRAIL_BUCKET.to_owned()),
        cloudwatch_logs_log_group_arn: None,
    };
    two_regional.status.insert(eu_trail.arn.clone(), logging());
    two_regional.status.insert(us_trail.arn.clone(), logging());
    two_regional
        .trails
        .insert(EU.to_owned(), Ok(vec![eu_trail]));
    two_regional
        .trails
        .insert(US.to_owned(), Ok(vec![us_trail]));
    assert_eq!(
        settled_with(&two_regional, rules::CLOUDTRAIL_LOG_PROTECTION, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_fails_on_unapproved_put_bucket_object_lock_configuration() {
    let settings = cloudtrail_settings();

    // 1. Unapproved IAM principal holding s3:PutBucketObjectLockConfiguration on the log bucket -> Fail.
    let mut iam_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = iam_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "lock-weakener",
            &[],
            vec![inline(
                "weaken-object-lock",
                &format!(
                    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:PutBucketObjectLockConfiguration","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}"}}]}}"#
                ),
            )],
        )));
    }
    let (iam_eval, iam_finished) = evaluated(&iam_fake, &settings).await;
    assert_eq!(iam_eval.outcome, Outcome::Failed);
    assert!(
        details(&iam_eval).contains("role lock-weakener"),
        "{}",
        details(&iam_eval)
    );
    assert_eq!(
        replay_eval(
            &iam_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            iam_eval,
            iam_finished
        ),
        Outcome::Failed
    );

    // 2. Unapproved S3 bucket policy granting s3:PutBucketObjectLockConfiguration -> Fail.
    let mut bucket_fake = cloudtrail_healthy();
    bucket_fake.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"AllowLockChange","Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:role/deploy"}},"Action":"s3:PutBucketObjectLockConfiguration","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}"}}]}}"#
        ))),
    );
    let (bucket_eval, bucket_finished) = evaluated(&bucket_fake, &settings).await;
    assert_eq!(bucket_eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &bucket_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            bucket_eval,
            bucket_finished
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_honors_unconditional_iam_and_bucket_policy_denies_only() {
    let settings = cloudtrail_settings();

    // 1. Unconditional IAM Deny (absent Condition and empty {}) clears an Allow on the log bucket -> Pass.
    for (role_name, condition_clause) in [
        ("s3-uncond-denied", ""),
        ("s3-empty-cond-denied", r#","Condition":{}"#),
    ] {
        let mut fake = cloudtrail_healthy();
        if let Some(Ok(auth_page)) = fake.authorization.get_mut(&None) {
            auth_page.items.push(Authorization::Role(principal(
                role_name,
                &[],
                vec![
                    inline(
                        "s3-full",
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
                    ),
                    inline(
                        "deny-log-bucket",
                        &format!(
                            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Action":"s3:*","Resource":["arn:aws:s3:::{CLOUDTRAIL_BUCKET}","arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"]{condition_clause}}}]}}"#
                        ),
                    ),
                ],
            )));
        }
        let (eval, finished_at) = evaluated(&fake, &settings).await;
        assert_eq!(
            eval.outcome,
            Outcome::Passed,
            "{role_name}: unconditional IAM Deny must clear Allow"
        );
        assert_eq!(
            replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
            Outcome::Passed
        );
    }

    // 2. Conditional IAM Deny must NOT clear an Allow -> Fail.
    let mut cond_deny_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = cond_deny_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "s3-cond-denied",
            &[],
            vec![
                inline(
                    "s3-full",
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
                ),
                inline(
                    "cond-deny-log-bucket",
                    &format!(
                        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Action":"s3:*","Resource":["arn:aws:s3:::{CLOUDTRAIL_BUCKET}","arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"],"Condition":{{"StringEquals":{{"aws:PrincipalTag/env":"prod"}}}}}}]}}"#
                    ),
                ),
            ],
        )));
    }
    let (cond_eval, cond_finished) = evaluated(&cond_deny_fake, &settings).await;
    assert_eq!(cond_eval.outcome, Outcome::Failed);
    assert!(details(&cond_eval).contains("role s3-cond-denied"));
    assert_eq!(
        replay_eval(
            &cond_deny_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            cond_eval,
            cond_finished
        ),
        Outcome::Failed
    );

    // 3. S3 bucket-policy Deny with ArnNotEquals: aws:PrincipalArn: [approved_admin] clears an
    //    unapproved developer's AmazonS3FullAccess AND stays replay-sound when approved_admin is
    //    removed from approved_log_admin_principals.
    let sec_admin_arn = format!("arn:aws:iam::{ACCOUNT}:role/sec-log-admin");
    let both_approved = EssentialEightSettings::defaults()
        .with_cloudtrail_min_retention_days(90)
        .with_cloudtrail_log_admin_principals(&[&admin_arn(), &sec_admin_arn]);

    let mut scoped_deny_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = scoped_deny_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "developer-s3-full",
            &[],
            vec![inline(
                "AmazonS3FullAccess",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
            )],
        )));
    }
    scoped_deny_fake.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [
                    {{
                        "Sid": "DenyNonApprovedLogAdmin",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": [
                            "arn:aws:s3:::{CLOUDTRAIL_BUCKET}",
                            "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"
                        ],
                        "Condition": {{
                            "ArnNotEquals": {{
                                "aws:PrincipalArn": "{sec_admin_arn}"
                            }}
                        }}
                    }}
                ]
            }}"#
        ))),
    );
    let (scoped_eval, scoped_finished) = evaluated(&scoped_deny_fake, &both_approved).await;
    assert_eq!(scoped_eval.outcome, Outcome::Passed);
    let scoped_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        scoped_eval,
        scoped_deny_fake.now_utc,
        scoped_finished,
    );
    verify_portable_bundle(&scoped_check);

    // Removing sec_admin_arn from approved_log_admin_principals (keeping priya approved) must
    // cause offline replay to reject Passed and evaluate as Failed.
    let mut removed_admin = serde_json::to_value(&scoped_check).unwrap();
    for entry in removed_admin["settings"].as_array_mut().unwrap() {
        if entry["key"] == CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key {
            entry["value"]["names"] = json!([admin_arn()]);
        }
    }
    assert!(
        replayed(
            removed_admin.clone(),
            rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix,
        )
        .is_err(),
        "removing exempted bucket-policy Deny admin must reject Passed on replay"
    );
    removed_admin["outcome"] = json!("failed");
    assert_eq!(
        replayed(removed_admin, rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix)
            .expect("flipped replay with removed exempted admin must succeed")
            .outcome,
        Outcome::Failed
    );

    // 4. Multi-ScopedS3Deny union replay soundness: Deny 1 blocks object tamper exempting priya,
    //    Deny 2 blocks bucket tamper exempting sec-auditor. Passing requires BOTH approved;
    //    removing sec-auditor on offline replay must fail closed.
    let auditor_arn = format!("arn:aws:iam::{ACCOUNT}:role/sec-auditor");
    let multi_approved = EssentialEightSettings::defaults()
        .with_cloudtrail_min_retention_days(90)
        .with_cloudtrail_log_admin_principals(&[&admin_arn(), &auditor_arn]);
    let mut multi_deny_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = multi_deny_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "developer-s3-full",
            &[],
            vec![inline(
                "AmazonS3FullAccess",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
            )],
        )));
    }
    multi_deny_fake.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [
                    {{
                        "Sid": "DenyObjectTamper",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"],
                        "Resource": "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*",
                        "Condition": {{
                            "ArnNotEquals": {{"aws:PrincipalArn": "{}"}}
                        }}
                    }},
                    {{
                        "Sid": "DenyBucketTamper",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": [
                            "s3:PutBucketObjectLockConfiguration",
                            "s3:PutBucketVersioning",
                            "s3:PutBucketPolicy",
                            "s3:DeleteBucketPolicy",
                            "s3:PutBucketPublicAccessBlock",
                            "s3:DeleteBucket",
                            "s3:PutLifecycleConfiguration"
                        ],
                        "Resource": "arn:aws:s3:::{CLOUDTRAIL_BUCKET}",
                        "Condition": {{
                            "ArnNotEquals": {{"aws:PrincipalArn": "{auditor_arn}"}}
                        }}
                    }}
                ]
            }}"#,
            admin_arn()
        ))),
    );
    let (multi_eval, multi_finished) = evaluated(&multi_deny_fake, &multi_approved).await;
    assert_eq!(multi_eval.outcome, Outcome::Passed);
    let multi_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        multi_eval,
        multi_deny_fake.now_utc,
        multi_finished,
    );
    verify_portable_bundle(&multi_check);

    let mut drop_auditor = serde_json::to_value(&multi_check).unwrap();
    for entry in drop_auditor["settings"].as_array_mut().unwrap() {
        if entry["key"] == CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS.key {
            entry["value"]["names"] = json!([admin_arn()]);
        }
    }
    assert!(
        replayed(
            drop_auditor.clone(),
            rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix,
        )
        .is_err(),
        "multi-ScopedS3Deny union must reject Passed when one exempted admin is removed"
    );
    drop_auditor["outcome"] = json!("failed");
    assert_eq!(
        replayed(drop_auditor, rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix)
            .expect("multi-ScopedS3Deny replay must produce Failed when one admin is removed")
            .outcome,
        Outcome::Failed
    );

    // 5. Non-IAM assumed-role ARN in ScopedS3Deny fails closed (cannot clear IAM principal).
    let assumed_role_arn = format!("arn:aws:sts::{ACCOUNT}:assumed-role/sec-admin/session");
    let sts_approved = EssentialEightSettings::defaults()
        .with_cloudtrail_min_retention_days(90)
        .with_cloudtrail_log_admin_principals(&[&admin_arn(), &assumed_role_arn]);
    let mut sts_deny_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = sts_deny_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "developer-s3-full",
            &[],
            vec![inline(
                "AmazonS3FullAccess",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
            )],
        )));
    }
    sts_deny_fake.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Sid": "DenyWithStsExempt",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        "arn:aws:s3:::{CLOUDTRAIL_BUCKET}",
                        "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"
                    ],
                    "Condition": {{"ArnNotEquals": {{"aws:PrincipalArn": "{assumed_role_arn}"}}}}
                }}]
            }}"#
        ))),
    );
    let (sts_eval, sts_finished) = evaluated(&sts_deny_fake, &sts_approved).await;
    assert_eq!(sts_eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &sts_deny_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            sts_eval,
            sts_finished
        ),
        Outcome::Failed
    );

    // 6. Unconditional S3 bucket-policy Deny neutralizes a destructive bucket-policy Allow -> Pass.
    let mut neutralized = cloudtrail_healthy();
    neutralized.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [
                    {{
                        "Sid": "AllowDelete",
                        "Effect": "Allow",
                        "Principal": {{"AWS": "arn:aws:iam::{ACCOUNT}:role/deploy"}},
                        "Action": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"
                    }},
                    {{
                        "Sid": "UnconditionalDenyDelete",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*"
                    }}
                ]
            }}"#
        ))),
    );
    let (neutral_eval, neutral_finished) = evaluated(&neutralized, &settings).await;
    assert_eq!(neutral_eval.outcome, Outcome::Passed);
    assert_eq!(
        replay_eval(
            &neutralized,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            neutral_eval,
            neutral_finished
        ),
        Outcome::Passed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_large_iam_holder_set_fits_portable_export_and_replays() {
    let delete_policy_arn = format!("arn:aws:iam::{ACCOUNT}:policy/s3-delete-all");
    let delete_policy_doc =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"*"}]}"#;

    // (a) Unapproved witnesses present (~900 roles holding s3:DeleteObject on *):
    //     uncompacted receipt exceeds portable::MAX_BYTES; collect::recorded compacts iamHolders
    //     to fit within MAX_BYTES, keeps Outcome::Failed, records omittedIamHolders > 0, and
    //     verifies cleanly offline.
    let mut failing_large = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = failing_large.authorization.get_mut(&None) {
        auth_page.items.push(managed(
            &delete_policy_arn,
            "s3-delete-all",
            900,
            delete_policy_doc,
        ));
        for i in 0..900usize {
            let role_name =
                format!("log-admin-workload-role-production-environment-audit-target-{i:04}");
            auth_page.items.push(Authorization::Role(principal(
                &role_name,
                &[&delete_policy_arn],
                Vec::new(),
            )));
        }
    }
    let settings = cloudtrail_settings();
    let (fail_eval, fail_finished) = evaluated(&failing_large, &settings).await;
    assert_eq!(fail_eval.outcome, Outcome::Failed);

    let uncompacted_fail = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        fail_eval.clone(),
        failing_large.now_utc,
        fail_finished,
    );
    assert!(
        !portable::fits("northwind", &uncompacted_fail),
        "uncompacted 900-role receipt must exceed portable::MAX_BYTES"
    );

    let recorded_fail = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        fail_eval,
        failing_large.now_utc,
        fail_finished,
    );
    assert_eq!(recorded_fail.outcome(), Outcome::Failed);
    let verified_fail = verify_portable_bundle(&recorded_fail);
    assert_eq!(verified_fail.outcome, Outcome::Failed);

    let fail_record = serde_json::to_value(&recorded_fail).unwrap();
    let JudgedPayload::Evaluated(fail_judged) =
        serde_json::from_value::<JudgedPayload<CloudTrailLogProtectionInputs>>(
            fail_record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudTrailLogProtectionInputs");
    };
    assert!(fail_judged.omitted_iam_holders > 0);
    assert_eq!(
        fail_judged.iam_holders.len() + fail_judged.omitted_iam_holders,
        901
    );

    // (b) All holders approved (900 users + 900 roles sharing 900 approved short names + priya =
    //     1,801 holders): live evaluation is Passed, uncompacted receipt exceeds MAX_BYTES,
    //     collect::recorded compacts iamHolders to fit, fails closed to InsufficientEvidence with
    //     `judged-iam-holders-compacted`, and verify_judged agrees.
    let mut approved_large = cloudtrail_healthy();
    let mut approved_names: Vec<String> = Vec::with_capacity(901);
    approved_names.push("priya".to_owned());
    if let Some(Ok(auth_page)) = approved_large.authorization.get_mut(&None) {
        auth_page.items.push(managed(
            &delete_policy_arn,
            "s3-delete-all",
            1800,
            delete_policy_doc,
        ));
        for i in 0..900usize {
            let name = format!("adm{i:04}");
            approved_names.push(name.clone());
            auth_page.items.push(Authorization::User(principal(
                &name,
                &[&delete_policy_arn],
                Vec::new(),
            )));
            auth_page.items.push(Authorization::Role(principal(
                &name,
                &[&delete_policy_arn],
                Vec::new(),
            )));
        }
    }
    let approved_refs: Vec<&str> = approved_names.iter().map(String::as_str).collect();
    let all_approved_settings = EssentialEightSettings::defaults()
        .with_cloudtrail_min_retention_days(90)
        .with_cloudtrail_log_admin_principals(&approved_refs);

    let (pass_eval, pass_finished) = evaluated(&approved_large, &all_approved_settings).await;
    assert_eq!(pass_eval.outcome, Outcome::Passed);

    let uncompacted_pass = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        pass_eval.clone(),
        approved_large.now_utc,
        pass_finished,
    );
    assert!(
        !portable::fits("northwind", &uncompacted_pass),
        "uncompacted 1,801-holder approved receipt must exceed portable::MAX_BYTES"
    );

    let recorded_pass = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        pass_eval,
        approved_large.now_utc,
        pass_finished,
    );
    assert_eq!(recorded_pass.outcome(), Outcome::InsufficientEvidence);
    assert!(
        recorded_pass
            .observations()
            .iter()
            .any(|obs| obs.key == "judged-iam-holders-compacted"),
        "compacted approved receipt must record judged-iam-holders-compacted observation"
    );
    let verified_pass = verify_portable_bundle(&recorded_pass);
    assert_eq!(verified_pass.outcome, Outcome::InsufficientEvidence);

    let pass_record = serde_json::to_value(&recorded_pass).unwrap();
    let JudgedPayload::Evaluated(pass_judged) =
        serde_json::from_value::<JudgedPayload<CloudTrailLogProtectionInputs>>(
            pass_record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudTrailLogProtectionInputs");
    };
    assert!(pass_judged.omitted_iam_holders > 0);
    assert_eq!(
        pass_judged.iam_holders.len() + pass_judged.omitted_iam_holders,
        1801
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_expands_policy_variables_conservatively_in_iam_resources() {
    let settings = cloudtrail_settings();

    // 1. ${aws:PrincipalAccount} in S3 bucket Resource ARN matches account-suffixed log bucket -> Fail.
    let acct_bucket = format!("northwind-cloudtrail-logs-{ACCOUNT}");
    let mut acct_var_fake = cloudtrail_healthy();
    let mut acct_trail = multi_region_trail();
    acct_trail.s3_bucket_name = Some(acct_bucket.clone());
    for region in regions() {
        acct_var_fake
            .trails
            .insert(region, Ok(vec![acct_trail.clone()]));
    }
    if let Some(Ok(buckets_page)) = acct_var_fake.s3_buckets.get_mut(&None) {
        buckets_page.items.push(S3Bucket {
            name: acct_bucket.clone(),
            region: Some(US.to_owned()),
        });
    }
    acct_var_fake.s3_object_lock.insert(
        acct_bucket.clone(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: Some(365),
            years: None,
        })),
    );
    acct_var_fake.s3_bucket_versioning.insert(
        acct_bucket.clone(),
        Ok(S3BucketVersioningRead::Configured(S3BucketVersioning {
            status: Some("Enabled".to_owned()),
            mfa_delete: None,
        })),
    );
    acct_var_fake.s3_bucket_public_access_block.insert(
        acct_bucket.clone(),
        Ok(S3BucketPublicAccessBlockRead::Configured(
            PublicAccessBlock {
                block_public_acls: true,
                ignore_public_acls: true,
                block_public_policy: true,
                restrict_public_buckets: true,
            },
        )),
    );
    acct_var_fake.s3_bucket_policy_status.insert(
        acct_bucket.clone(),
        Ok(S3BucketPolicyStatusRead::Status { is_public: false }),
    );
    acct_var_fake.s3_bucket_policy.insert(
        acct_bucket.clone(),
        Ok(S3BucketPolicyRead::Policy(
            compliant_cloudtrail_delivery_policy(&acct_bucket),
        )),
    );
    if let Some(Ok(auth_page)) = acct_var_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "acct-var-tamper",
            &[],
            vec![inline(
                "acct-var-delete",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::northwind-cloudtrail-logs-${aws:PrincipalAccount}/*"}]}"#,
            )],
        )));
    }
    let (acct_eval, acct_finished) = evaluated(&acct_var_fake, &settings).await;
    assert_eq!(acct_eval.outcome, Outcome::Failed);
    assert!(details(&acct_eval).contains("role acct-var-tamper"));
    assert_eq!(
        replay_eval(
            &acct_var_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            acct_eval,
            acct_finished
        ),
        Outcome::Failed
    );

    // 2. Unresolvable ${aws:PrincipalTag/team} in S3 bucket Resource ARN expands conservatively
    //    to wildcard -> matches protected log bucket -> Fail.
    let mut tag_var_fake = cloudtrail_healthy();
    if let Some(Ok(auth_page)) = tag_var_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "tag-var-tamper",
            &[],
            vec![inline(
                "tag-var-delete",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::northwind-${aws:PrincipalTag/team}-logs/*"}]}"#,
            )],
        )));
    }
    let (tag_eval, tag_finished) = evaluated(&tag_var_fake, &settings).await;
    assert_eq!(tag_eval.outcome, Outcome::Failed);
    assert!(details(&tag_eval).contains("role tag-var-tamper"));
    assert_eq!(
        replay_eval(
            &tag_var_fake,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            tag_eval,
            tag_finished
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudtrail_log_protection_rejects_inconsistent_judged_tampering() {
    let fake = cloudtrail_healthy();
    let settings = cloudtrail_settings();
    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        eval,
        fake.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();

    for (label, outcome, forged_judged) in [
        (
            "regionCount 0 with unconditionalFailures 1",
            "failed",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "regionCount": 0,
                "activeTrailCount": 0,
                "anyListError": false,
                "anyUnproven": false,
                "unconditionalFailures": 1,
                "iamRead": true,
                "anyIamPolicyUnread": false
            }),
        ),
        (
            "regionCount 0 with activeTrailCount 1",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "regionCount": 0,
                "activeTrailCount": 1,
                "anyListError": false,
                "anyUnproven": false,
                "unconditionalFailures": 0,
                "minComplianceRetentionDays": 365,
                "iamRead": true,
                "anyIamPolicyUnread": false
            }),
        ),
        (
            "omittedIamHolders 1 with empty iamHolders",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "regionCount": 2,
                "activeTrailCount": 1,
                "anyListError": false,
                "anyUnproven": false,
                "unconditionalFailures": 0,
                "minComplianceRetentionDays": 365,
                "iamRead": true,
                "anyIamPolicyUnread": false,
                "omittedIamHolders": 1
            }),
        ),
        (
            "iamRead false with omittedIamHolders 1",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "regionCount": 2,
                "activeTrailCount": 1,
                "anyListError": false,
                "anyUnproven": false,
                "unconditionalFailures": 0,
                "minComplianceRetentionDays": 365,
                "iamRead": false,
                "anyIamPolicyUnread": false,
                "iamHolders": [{"kind": "user", "name": "priya"}],
                "omittedIamHolders": 1
            }),
        ),
    ] {
        let mut tampered = record.clone();
        tampered["outcome"] = json!(outcome);
        tampered["judged"] = forged_judged;
        assert!(
            replayed(tampered, rules::CLOUDTRAIL_LOG_PROTECTION.check_prefix).is_err(),
            "{label} must be rejected by offline replay"
        );
    }
}

#[tokio::test]
async fn cloudtrail_log_protection_failing_and_unparseable_policy_receipts_never_leak_secrets() {
    let settings = cloudtrail_settings();
    let secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "AWS_SECRET_ACCESS_KEY",
        "super-secret-value",
        "x-amz-security-token",
        "FwoGZXIvYXdzE",
    ];

    // 1. Failing fixture with synthetic secrets injected into destructive bucket policy Condition,
    //    unapproved IAM policy Condition, and an unparseable IAM policy body.
    let mut failing = cloudtrail_healthy();
    failing.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Sid": "AllowDeleteWithSecretCondition",
                    "Effect": "Allow",
                    "Principal": {{"AWS": "arn:aws:iam::{ACCOUNT}:role/deploy"}},
                    "Action": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::{CLOUDTRAIL_BUCKET}/*",
                    "Condition": {{
                        "StringEquals": {{
                            "aws:Referer": "AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE"
                        }}
                    }}
                }}]
            }}"#
        ))),
    );
    if let Some(Ok(auth_page)) = failing.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "secret-tamper-role",
            &[],
            vec![
                inline(
                    "tamper-with-secret-condition",
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutBucketObjectLockConfiguration","Resource":"*","Condition":{"StringEquals":{"aws:RequestTag/token":"ASIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}}]}"#,
                ),
                inline(
                    "corrupt-policy-with-secret",
                    "{not-json AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE",
                ),
            ],
        )));
    }
    let (fail_eval, fail_finished) = evaluated(&failing, &settings).await;
    assert_eq!(fail_eval.outcome, Outcome::Failed);
    let fail_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        fail_eval,
        failing.now_utc,
        fail_finished,
    );
    verify_portable_bundle(&fail_check);
    let fail_serialized = serde_json::to_string(&fail_check).unwrap();
    for secret in secrets {
        assert!(
            !fail_serialized.contains(secret),
            "failing CloudTrail receipt must not leak secret substring {secret}"
        );
    }

    // 2. Unparseable S3 bucket policy containing synthetic secrets -> InsufficientEvidence and
    //    never echoes the raw bucket policy payload into the receipt.
    let mut unparseable = cloudtrail_healthy();
    unparseable.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(
            "{malformed AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
        )),
    );
    let (unp_eval, unp_finished) = evaluated(&unparseable, &settings).await;
    assert_eq!(unp_eval.outcome, Outcome::InsufficientEvidence);
    let unp_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDTRAIL_LOG_PROTECTION,
        unp_eval,
        unparseable.now_utc,
        unp_finished,
    );
    verify_portable_bundle(&unp_check);
    let unp_serialized = serde_json::to_string(&unp_check).unwrap();
    for secret in secrets {
        assert!(
            !unp_serialized.contains(secret),
            "unparseable-policy CloudTrail receipt must not leak secret substring {secret}"
        );
    }
}

#[tokio::test]
async fn cloudtrail_log_protection_reports_cross_account_unknown_when_list_buckets_is_denied() {
    let settings = cloudtrail_settings();
    let mut fake = cloudtrail_healthy();
    fake.s3_buckets.insert(None, Err(CallError::Denied));

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let text = details(&eval);
    assert!(
        text.contains("crossAccount=unknown"),
        "denied ListAllMyBuckets must record crossAccount=unknown: {text}"
    );
    assert!(
        !text.contains("crossAccount=false"),
        "denied ListAllMyBuckets must not record crossAccount=false: {text}"
    );
    assert_eq!(
        replay_eval(&fake, rules::CLOUDTRAIL_LOG_PROTECTION, eval, finished_at),
        Outcome::InsufficientEvidence
    );
}
