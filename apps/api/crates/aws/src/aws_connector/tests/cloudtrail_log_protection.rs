//! Contract, fixture, and offline replay tests for `aws-cloudtrail-log-protection@1`
//! (`ISM-1815` / SOC 2 `CC6.1` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_BUCKET, EssentialEightSettings, Fake, Outcome, S3Bucket,
    S3BucketPolicyRead, US, collect, eval_rule,
    fixtures::{admin_arn, verify_portable_bundle},
    healthy, inline, principal, regions, rules,
};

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
