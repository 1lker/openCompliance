//! Contract, fixture, and offline replay tests for `aws-cloudwatch-log-group-protection@1`
//! (IAN-497, `ISM-1815` / SOC 2 `CC6.1`, `CC7.2` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_LOG_GROUP, CallError, CoverageReason, CoverageState, EU,
    EssentialEightSettings, Fake, LogGroup, Outcome, Page, PasswordStandard, RuleIdentity, US,
    collect, details, healthy, inline, lease, managed, multi_region_trail, page, principal,
    regions, replayed, rules, settled_with,
};
use crate::aws_connector::essential_eight_settings::{
    CW_APPROVED_LOG_ADMIN_PRINCIPALS, CW_LOG_GROUP_ALLOW_NEVER_EXPIRE,
    CW_LOG_GROUP_MIN_RETENTION_DAYS, CW_SECURITY_LOG_GROUP_PREFIXES,
};

const VPC_FLOW_LOG_GROUP: &str = "/aws/vpc/flow-logs";
const UNRELATED_LOG_GROUP: &str = "/app/dev/scratch";
const LOG_KMS_KEY: &str =
    "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab";

fn admin_arn() -> String {
    format!("arn:aws:iam::{ACCOUNT}:user/priya")
}

fn cw_log_group_settings() -> EssentialEightSettings {
    let admin = admin_arn();
    EssentialEightSettings::defaults()
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_group_allow_never_expire(false)
        .with_cw_log_admin_principals(&[&admin])
}

fn protected_group(region: &str, name: &str, retention_days: Option<i32>) -> LogGroup {
    LogGroup {
        name: name.to_owned(),
        retention_days,
        arn: Some(format!(
            "arn:aws:logs:{region}:{ACCOUNT}:log-group:{name}:*"
        )),
        deletion_protection_enabled: Some(true),
        kms_key_id: Some(LOG_KMS_KEY.to_owned()),
    }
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
        .find(|(identity, _)| identity.id == rules::CLOUDWATCH_LOG_GROUP_PROTECTION.id)
        .expect("aws-cloudwatch-log-group-protection evaluation must be emitted")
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
async fn cloudwatch_log_group_protection_passes_and_auto_includes_cloudtrail_log_groups() {
    let fake = cw_log_group_healthy();
    let settings = cw_log_group_settings();

    let (eval, finished_at) = evaluated(&fake, &settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    assert!(eval.coverage.reasons().is_empty());

    let text = details(&eval);
    assert!(
        text.contains(&format!("logGroupName={CLOUDTRAIL_LOG_GROUP}")),
        "{text}"
    );
    assert!(
        text.contains(&format!("logGroupName={VPC_FLOW_LOG_GROUP}")),
        "{text}"
    );
    assert!(text.contains("deletionProtectionEnabled=true"), "{text}");
    assert!(text.contains("retentionInDays=365"), "{text}");
    assert!(text.contains(&format!("kmsKeyId={LOG_KMS_KEY}")), "{text}");
    assert!(!text.contains(UNRELATED_LOG_GROUP), "{text}");

    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        eval,
        fake.now_utc,
        finished_at,
    );
    let receipt_json = serde_json::to_string(&check).unwrap();
    assert!(!receipt_json.contains("AKIA"), "{receipt_json}");
    assert!(!receipt_json.contains("ASIA"), "{receipt_json}");
    assert!(!receipt_json.contains("SecretAccessKey"), "{receipt_json}");
    assert!(!receipt_json.contains("FilterLogEvents"), "{receipt_json}");
    assert_eq!(
        replayed(
            serde_json::to_value(&check).unwrap(),
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix,
        )
        .expect("portable receipt must verify offline")
        .outcome,
        Outcome::Passed
    );

    // Even when security_log_group_prefixes is unset, an existing CloudTrail-linked log group
    // is auto-included and passes when compliant.
    let auto_only_settings = EssentialEightSettings::defaults()
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_admin_principals(&[&admin_arn()]);
    let (auto_eval, auto_finished) = evaluated(&fake, &auto_only_settings).await;
    assert_eq!(auto_eval.outcome, Outcome::Passed);
    assert_eq!(auto_eval.coverage.state(), CoverageState::Complete);
    assert_eq!(
        replay_eval(
            &fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            auto_eval,
            auto_finished
        ),
        Outcome::Passed
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_fails_when_deletion_protection_is_false_or_omitted() {
    let settings = cw_log_group_settings();

    // deletionProtectionEnabled = false -> Fail.
    let mut disabled = cw_log_group_healthy();
    disabled.log_groups.insert(
        (US.to_owned(), None),
        page(vec![LogGroup {
            name: CLOUDTRAIL_LOG_GROUP.to_owned(),
            retention_days: Some(365),
            arn: Some(format!(
                "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"
            )),
            deletion_protection_enabled: Some(false),
            kms_key_id: Some(LOG_KMS_KEY.to_owned()),
        }]),
    );
    let (eval, finished_at) = evaluated(&disabled, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let text = details(&eval);
    assert!(text.contains(CLOUDTRAIL_LOG_GROUP), "{text}");
    assert!(text.contains("deletionProtectionEnabled=false"), "{text}");
    assert_eq!(
        replay_eval(
            &disabled,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // deletionProtectionEnabled = None (omitted by AWS) -> Fail.
    let mut omitted = cw_log_group_healthy();
    omitted.log_groups.insert(
        (US.to_owned(), None),
        page(vec![LogGroup {
            name: CLOUDTRAIL_LOG_GROUP.to_owned(),
            retention_days: Some(365),
            arn: Some(format!(
                "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"
            )),
            deletion_protection_enabled: None,
            kms_key_id: None,
        }]),
    );
    let (eval, finished_at) = evaluated(&omitted, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("omitted deletionProtectionEnabled"));
    assert_eq!(
        replay_eval(
            &omitted,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_enforces_min_retention_and_allow_never_expire() {
    let settings = cw_log_group_settings();

    // Finite retention below min_retention_days -> Fail.
    let mut short = cw_log_group_healthy();
    short.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![protected_group(EU, VPC_FLOW_LOG_GROUP, Some(30))]),
    );
    let (eval, finished_at) = evaluated(&short, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("retentionInDays=30"));
    assert_eq!(
        replay_eval(
            &short,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // Never-expire log group (retention_days = None):
    let mut never_expire = cw_log_group_healthy();
    never_expire.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![protected_group(EU, VPC_FLOW_LOG_GROUP, None)]),
    );

    // 1. allow_never_expire = false -> Fail.
    let (eval, finished_at) = evaluated(&never_expire, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &never_expire,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // 2. allow_never_expire = true -> Pass.
    let allow_settings = settings.clone().with_cw_log_group_allow_never_expire(true);
    let (eval, finished_at) = evaluated(&never_expire, &allow_settings).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(
        replay_eval(
            &never_expire,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Passed
    );

    // 3. allow_never_expire unset -> InsufficientEvidence + SettingNotSet.
    let unset_allow_settings = EssentialEightSettings::defaults()
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_admin_principals(&[&admin_arn()]);
    let (eval, finished_at) = evaluated(&never_expire, &unset_allow_settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key]
    );
    assert_eq!(
        replay_eval(
            &never_expire,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_enforces_iam_principal_guard() {
    let settings = cw_log_group_settings();

    // Unapproved IAM role holding DeleteLogGroup, PutLogGroupDeletionProtection, or PutRetentionPolicy -> Fail.
    for action in [
        "logs:DeleteLogGroup",
        "logs:PutLogGroupDeletionProtection",
        "logs:PutRetentionPolicy",
        "logs:DeleteRetentionPolicy",
        "logs:DeleteLogStream",
    ] {
        let mut fake = cw_log_group_healthy();
        if let Some(Ok(auth_page)) = fake.authorization.get_mut(&None) {
            auth_page.items.push(Authorization::Role(principal(
                "cw-tamper",
                &[],
                vec![inline(
                    "cw-admin",
                    &format!(
                        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"*"}}]}}"#
                    ),
                )],
            )));
        }
        let (eval, finished_at) = evaluated(&fake, &settings).await;
        assert_eq!(eval.outcome, Outcome::Failed, "action {action} must fail");
        assert!(details(&eval).contains("role cw-tamper"));
        assert_eq!(
            replay_eval(
                &fake,
                rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
                eval,
                finished_at
            ),
            Outcome::Failed
        );
    }

    // Group-inherited managed policy granting logs:PutLogGroupDeletionProtection on the
    // CloudTrail log group ARN fails and names the user.
    let mut group_user = cw_log_group_healthy();
    let policy_arn = format!("arn:aws:iam::{ACCOUNT}:policy/cw-log-admin");
    if let Some(Ok(auth_page)) = group_user.authorization.get_mut(&None) {
        let mut bob = principal("bob", &[], Vec::new());
        bob.groups.push("sec-engineers".to_owned());
        auth_page.items.push(Authorization::User(bob));
        auth_page.items.push(Authorization::Group(principal(
            "sec-engineers",
            &[&policy_arn],
            Vec::new(),
        )));
        auth_page.items.push(managed(
            &policy_arn,
            "cw-log-admin",
            1,
            &format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"logs:PutLogGroupDeletionProtection","Resource":"arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"}}]}}"#
            ),
        ));
    }
    let (eval, finished_at) = evaluated(&group_user, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(details(&eval).contains("user bob"));
    assert_eq!(
        replay_eval(
            &group_user,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );

    // Unapproved IAM role holding logs:DeleteLogGroup ONLY on unrelated app log groups -> Pass.
    let mut unrelated_role = cw_log_group_healthy();
    if let Some(Ok(auth_page)) = unrelated_role.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "app-dev",
            &[],
            vec![inline(
                "dev-logs-only",
                &format!(
                    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"logs:DeleteLogGroup","Resource":"arn:aws:logs:{US}:{ACCOUNT}:log-group:/app/dev/*"}}]}}"#
                ),
            )],
        )));
    }
    assert_eq!(
        settled_with(
            &unrelated_role,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            &settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // State::None (zero approved log admins) fails when priya holds AdministratorAccess.
    let zero_admins = settings.with_no_cw_log_admin_principals();
    let fake = cw_log_group_healthy();
    let (eval, finished_at) = evaluated(&fake, &zero_admins).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(
            &fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_missing_params_gaps_truncated_paging_and_tamper_detection()
{
    let settings = cw_log_group_settings();

    // 1. Unset security_log_group_prefixes with zero CloudTrail-linked log groups -> InsufficientEvidence + SettingNotSet.
    let mut no_ct_log_group = cw_log_group_healthy();
    let mut trail = multi_region_trail();
    trail.cloudwatch_logs_log_group_arn = None;
    for region in regions() {
        no_ct_log_group
            .trails
            .insert(region, Ok(vec![trail.clone()]));
    }
    let unset_prefixes = EssentialEightSettings::defaults()
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_admin_principals(&[&admin_arn()]);
    let (eval, finished_at) = evaluated(&no_ct_log_group, &unset_prefixes).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CW_SECURITY_LOG_GROUP_PREFIXES.key]
    );
    assert_eq!(
        replay_eval(
            &no_ct_log_group,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 2. Unset approved_log_admin_principals -> InsufficientEvidence + SettingNotSet.
    let fake = cw_log_group_healthy();
    let unset_admins = EssentialEightSettings::defaults()
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_group_min_retention_days(90);
    let (eval, finished_at) = evaluated(&fake, &unset_admins).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CW_APPROVED_LOG_ADMIN_PRINCIPALS.key]
    );
    assert_eq!(
        replay_eval(
            &fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 3. Unset min_retention_days -> InsufficientEvidence + SettingNotSet.
    let unset_retention = EssentialEightSettings::defaults()
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_admin_principals(&[&admin_arn()]);
    let (eval, finished_at) = evaluated(&fake, &unset_retention).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        eval.blocking_settings,
        vec![CW_LOG_GROUP_MIN_RETENTION_DAYS.key]
    );
    assert_eq!(
        replay_eval(
            &fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 4. Denied DescribeLogGroups -> InsufficientEvidence + MissingPermission.
    let mut denied_logs = cw_log_group_healthy();
    denied_logs
        .log_groups
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(
            &denied_logs,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            &settings
        )
        .await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // 5. Truncated DescribeLogGroups pagination (throttled on page 2) -> InsufficientEvidence + RateLimit.
    let mut truncated_logs = cw_log_group_healthy();
    truncated_logs.log_groups.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![protected_group(US, CLOUDTRAIL_LOG_GROUP, Some(365))],
            next: Some("next-token-2".to_owned()),
        }),
    );
    truncated_logs.log_groups.insert(
        (US.to_owned(), Some("next-token-2".to_owned())),
        Err(CallError::Throttled),
    );
    let (eval, finished_at) = evaluated(&truncated_logs, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.coverage.reasons().contains(&CoverageReason::RateLimit));
    assert_eq!(
        replay_eval(
            &truncated_logs,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 6. Truncated IAM GetAccountAuthorizationDetails pagination (repeating token) -> InsufficientEvidence.
    let mut loop_iam = cw_log_group_healthy();
    let existing = loop_iam.authorization.remove(&None).unwrap().unwrap().items;
    loop_iam.authorization.insert(
        None,
        Ok(Page {
            items: existing,
            next: Some("repeat".to_owned()),
        }),
    );
    loop_iam.authorization.insert(
        Some("repeat".to_owned()),
        Ok(Page {
            items: Vec::new(),
            next: Some("repeat".to_owned()),
        }),
    );
    let (eval, finished_at) = evaluated(&loop_iam, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(
            &loop_iam,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 7. Cross-account CloudTrail CloudWatchLogsLogGroupArn -> InsufficientEvidence naming the ARN.
    const CROSS_ACCT_ARN: &str =
        "arn:aws:logs:us-east-1:999988887777:log-group:/aws/cloudtrail/central:*";
    let mut cross_acct = cw_log_group_healthy();
    let mut trail = multi_region_trail();
    trail.cloudwatch_logs_log_group_arn = Some(CROSS_ACCT_ARN.to_owned());
    for region in regions() {
        cross_acct.trails.insert(region, Ok(vec![trail.clone()]));
    }
    let (eval, finished_at) = evaluated(&cross_acct, &settings).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(details(&eval).contains(CROSS_ACCT_ARN));
    assert_eq!(
        replay_eval(
            &cross_acct,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            eval,
            finished_at
        ),
        Outcome::InsufficientEvidence
    );

    // 8. Offline replay rejects a receipt whose outcome was tampered from Failed to Passed.
    let mut failing = cw_log_group_healthy();
    failing.log_groups.insert(
        (US.to_owned(), None),
        page(vec![LogGroup {
            name: CLOUDTRAIL_LOG_GROUP.to_owned(),
            retention_days: Some(365),
            arn: Some(format!(
                "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"
            )),
            deletion_protection_enabled: Some(false),
            kms_key_id: None,
        }]),
    );
    let (eval, finished_at) = evaluated(&failing, &settings).await;
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        eval,
        failing.now_utc,
        finished_at,
    );
    let mut tampered = serde_json::to_value(&check).unwrap();
    tampered["outcome"] = serde_json::Value::String("passed".to_owned());
    assert!(
        replayed(
            tampered,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix
        )
        .is_err(),
        "offline replay must reject a tampered outcome"
    );
}
