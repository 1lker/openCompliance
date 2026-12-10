//! Contract, fixture, and offline replay tests for `aws-cloudtrail-log-protection@1`
//! (IAN-496, `ISM-1815` / SOC 2 `CC6.1`, `CC7.2` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_BUCKET, CallError, CoverageReason, CoverageState, EU,
    EssentialEightSettings, Fake, Outcome, Page, PasswordStandard, PublicAccessBlock, RuleIdentity,
    S3Bucket, S3BucketPolicyRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
    S3BucketVersioning, S3BucketVersioningRead, S3ObjectLock, S3ObjectLockRead, Trail, TrailStatus,
    US, collect, details, healthy, inline, lease, logging, multi_region_trail, principal, regions,
    replayed, rules, settled_with,
};
use crate::aws_connector::essential_eight_settings::{
    CLOUDTRAIL_APPROVED_LOG_ADMIN_PRINCIPALS, CLOUDTRAIL_MIN_RETENTION_DAYS,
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
    let (evaluations, finished_at) = collect::run_all(
        fake,
        &regions(),
        &PasswordStandard::default(),
        settings,
        &super::identity_center::healthy_settings(),
        &super::identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rules::CLOUDTRAIL_LOG_PROTECTION.id)
        .expect("aws-cloudtrail-log-protection evaluation must be emitted")
        .1;
    (eval, finished_at)
}

fn replay_eval(
    fake: &Fake,
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> Outcome {
    let check = collect::result(ACCOUNT, &regions(), rule, eval, fake.now_utc, finished_at);
    replayed(serde_json::to_value(&check).unwrap(), rule.check_prefix)
        .expect("portable receipt must verify offline")
        .outcome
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
    let receipt_json = serde_json::to_string(&check).unwrap();
    assert!(!receipt_json.contains("AKIA"), "{receipt_json}");
    assert!(!receipt_json.contains("ASIA"), "{receipt_json}");
    assert!(!receipt_json.contains("SecretAccessKey"), "{receipt_json}");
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

    // Bucket policy granting s3:DeleteObject only to approved admin -> Pass.
    let mut approved_bucket_policy = cloudtrail_healthy();
    approved_bucket_policy.s3_bucket_policy.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3BucketPolicyRead::Policy(format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{ACCOUNT}:user/priya"}},"Action":"s3:PutObjectLockConfiguration","Resource":"arn:aws:s3:::{CLOUDTRAIL_BUCKET}"}}]}}"#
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
