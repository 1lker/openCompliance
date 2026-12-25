//! Contract, fixture, and offline replay tests for `aws-cloudwatch-log-group-protection@1`
//! (`ISM-1815` / SOC 2 `CC6.1` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_LOG_GROUP, EU, EssentialEightSettings, Fake, LogGroup,
    Outcome, US, collect, eval_rule,
    fixtures::{admin_arn, protected_log_group, verify_portable_bundle},
    healthy, inline, page, principal, regions, rules,
};

const VPC_FLOW_LOG_GROUP: &str = "/aws/vpc/flow-logs";
const UNRELATED_LOG_GROUP: &str = "/app/dev/scratch";
const LOG_KMS_KEY: &str =
    "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab";

fn cw_log_group_settings() -> EssentialEightSettings {
    let admin = admin_arn();
    EssentialEightSettings::defaults()
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_group_allow_never_expire(false)
        .with_cw_log_admin_principals(&[&admin])
}

fn protected_group(region: &str, name: &str, retention_days: Option<i32>) -> LogGroup {
    protected_log_group(region, name, retention_days, Some(LOG_KMS_KEY.to_owned()))
}

fn cw_log_group_healthy() -> Fake {
    let mut fake = healthy();
    fake.log_groups.insert(
        (US.to_owned(), None),
        page(vec![
            protected_group(US, CLOUDTRAIL_LOG_GROUP, Some(365)),
            protected_group(US, VPC_FLOW_LOG_GROUP, Some(180)),
            // Out-of-scope unprotected application log group must not fail the rule.
            LogGroup {
                name: UNRELATED_LOG_GROUP.to_owned(),
                retention_days: Some(7),
                arn: Some(format!(
                    "arn:aws:logs:{US}:{ACCOUNT}:log-group:{UNRELATED_LOG_GROUP}:*"
                )),
                deletion_protection_enabled: Some(false),
                kms_key_id: None,
            },
        ]),
    );
    fake.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![protected_group(EU, VPC_FLOW_LOG_GROUP, Some(180))]),
    );
    fake
}

async fn evaluated(
    fake: &Fake,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule(fake, settings, rules::CLOUDWATCH_LOG_GROUP_PROTECTION).await
}

#[tokio::test]
async fn cloudwatch_log_group_protection_failing_receipt_never_leaks_injected_secrets() {
    let settings = cw_log_group_settings();
    let secrets = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "AWS_SECRET_ACCESS_KEY",
        "super-secret-value",
        "x-amz-security-token",
        "FwoGZXIvYXdzE",
    ];

    let mut failing = cw_log_group_healthy();
    failing.log_groups.insert(
        (US.to_owned(), None),
        page(vec![
            LogGroup {
                name: CLOUDTRAIL_LOG_GROUP.to_owned(),
                retention_days: Some(7),
                arn: Some(format!(
                    "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"
                )),
                deletion_protection_enabled: Some(false),
                kms_key_id: Some(LOG_KMS_KEY.to_owned()),
            },
            protected_group(US, VPC_FLOW_LOG_GROUP, Some(7)),
            // Out-of-scope application log group carrying synthetic secret strings.
            LogGroup {
                name: "/app/dev/AKIAIOSFODNN7EXAMPLE".to_owned(),
                retention_days: Some(7),
                arn: Some(format!(
                    "arn:aws:logs:{US}:{ACCOUNT}:log-group:/app/dev/ASIAIOSFODNN7EXAMPLE:*"
                )),
                deletion_protection_enabled: Some(false),
                kms_key_id: Some(
                    "AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE"
                        .to_owned(),
                ),
            },
        ]),
    );
    let (complete, finished_at) = evaluated(&failing, &settings).await;
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        complete,
        failing.now_utc,
        finished_at,
    );
    let ids: Vec<_> = check
        .failing_resources()
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            format!("log-group/{US}/{CLOUDTRAIL_LOG_GROUP}"),
            format!("log-group/{US}/{VPC_FLOW_LOG_GROUP}")
        ]
    );
    let record = serde_json::to_value(&check).unwrap();
    let finding = &record["finding"];
    assert_eq!(finding["unit"], "resource");
    assert_eq!(finding["failing"], ids.len());
    assert!(finding.get("total").is_none());
    assert_eq!(
        finding["itemLabels"],
        serde_json::json!([
            format!("{CLOUDTRAIL_LOG_GROUP} ({US})"),
            format!("{VPC_FLOW_LOG_GROUP} ({US})")
        ])
    );
    verify_portable_bundle(&check);

    if let Some(Ok(auth_page)) = failing.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "cw-secret-tamper",
            &[],
            vec![
                inline(
                    "cw-delete-secret-cond",
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:DeleteLogGroup","Resource":"*","Condition":{"StringEquals":{"aws:RequestTag/token":"AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=super-secret-value x-amz-security-token=FwoGZXIvYXdzE"}}}]}"#,
                ),
                inline(
                    "cw-malformed-secret-doc",
                    "{malformed ASIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY x-amz-security-token=FwoGZXIvYXdzE",
                ),
            ],
        )));
    }

    let (eval, finished_at) = evaluated(
        &failing,
        &settings.with_cw_security_log_group_prefixes(&["/aws/vpc/", "/aws/wfa/"]),
    )
    .await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(eval.facts.iter().any(|fact| {
        fact.key == "unmatched-log-group-prefixes" && fact.detail.contains(": /aws/wfa/.")
    }));
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        eval,
        failing.now_utc,
        finished_at,
    );
    verify_portable_bundle(&check);
    assert!(check.failing_resources().is_empty());
    let serialized = serde_json::to_string(&check).unwrap();
    for secret in secrets {
        assert!(
            !serialized.contains(secret),
            "failing CloudWatch receipt must not leak secret substring {secret}"
        );
    }
}
