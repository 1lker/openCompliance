//! Contract, fixture, and offline replay tests for `aws-cloudwatch-log-group-protection@1`
//! (`ISM-1815` / SOC 2 `CC6.1` / ISO 27001 `A.8.2`, `A.8.15` / GDPR `ART-32`).

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    ACCOUNT, Authorization, CLOUDTRAIL_LOG_GROUP, CallError, CoverageReason, CoverageState, EU,
    EssentialEightSettings, Fake, LogGroup, Outcome, Page, RuleIdentity, US, collect, details,
    eval_rule, healthy, inline, managed, multi_region_trail, page, principal, regions, replayed,
    rules, settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::{
        CW_APPROVED_LOG_ADMIN_PRINCIPALS, CW_LOG_GROUP_ALLOW_NEVER_EXPIRE,
        CW_LOG_GROUP_MIN_RETENTION_DAYS, CW_SECURITY_LOG_GROUP_PREFIXES,
        CloudWatchLogGroupProtectionInputs, JudgedPayload,
    },
    connector_contract::{CheckResult, portable},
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
    eval_rule(fake, settings, rules::CLOUDWATCH_LOG_GROUP_PROTECTION).await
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
        "exported aws-cloudwatch-log-group-protection receipt must fit portable::MAX_BYTES"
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

#[tokio::test]
async fn cloudwatch_log_group_protection_rejects_missing_min_finite_retention_tamper() {
    let settings = cw_log_group_settings();

    // 1. Primary tamper break-check: failing receipt with retentionInDays=7 < min_retention_days=90
    //    and allow_never_expire=false. Stripping `minFiniteRetentionDays` and flipping outcome to
    //    `passed` must be rejected by both `replayed` and `portable::verify_judged`.
    let mut short = cw_log_group_healthy();
    short.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![protected_group(EU, VPC_FLOW_LOG_GROUP, Some(7))]),
    );
    let (eval, finished_at) = evaluated(&short, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        eval,
        short.now_utc,
        finished_at,
    );
    let record = serde_json::to_value(&check).unwrap();
    assert_eq!(
        replayed(
            record.clone(),
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    let mut stripped_min = record.clone();
    stripped_min["judged"]
        .as_object_mut()
        .unwrap()
        .remove("minFiniteRetentionDays");
    stripped_min["outcome"] = json!("passed");
    assert!(
        replayed(
            stripped_min.clone(),
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix,
        )
        .is_err(),
        "stripping minFiniteRetentionDays to forge Passed must be rejected"
    );
    stripped_min.sort_all_objects();
    let stripped_digest = Sha256::digest(serde_json::to_vec(&stripped_min).unwrap());
    let tampered_bundle = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!(
            "{}-{stripped_digest:x}",
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix
        ),
        record: stripped_min,
    };
    let tampered_bytes = serde_json::to_vec(&tampered_bundle).unwrap();
    let tampered_sha = format!("sha256:{:x}", Sha256::digest(&tampered_bytes));
    assert!(
        portable::verify_judged(&tampered_bytes[..], &tampered_sha, rules::ALL, &rules::JUDGES)
            .is_err(),
        "portable::verify_judged must reject receipt with stripped minFiniteRetentionDays"
    );

    // 2. Additional consistency invariants on judged payload:
    //    - regionCount: 0 with non-zero counts / flags
    //    - minFiniteRetentionDays present when inScopeGroupCount == neverExpireGroups
    //    - omittedIamHolders > 0 with empty iamHolders
    for (label, outcome, forged_judged) in [
        (
            "regionCount 0 with inScopeGroupCount 1",
            "failed",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "queriedPrefixes": ["/aws/vpc/"],
                "hasCloudtrailLinkedGroups": false,
                "regionCount": 0,
                "inScopeGroupCount": 1,
                "anyListError": false,
                "anyUnproven": false,
                "unprotectedGroups": 1,
                "neverExpireGroups": 0,
                "minFiniteRetentionDays": 365,
                "iamRead": true,
                "anyIamPolicyUnread": false
            }),
        ),
        (
            "regionCount 0 with anyListError true",
            "insufficient_evidence",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "queriedPrefixes": ["/aws/vpc/"],
                "hasCloudtrailLinkedGroups": false,
                "regionCount": 0,
                "inScopeGroupCount": 0,
                "anyListError": true,
                "anyUnproven": false,
                "unprotectedGroups": 0,
                "neverExpireGroups": 0,
                "iamRead": true,
                "anyIamPolicyUnread": false
            }),
        ),
        (
            "minFiniteRetentionDays present when all groups never expire",
            "failed",
            json!({
                "kind": "evaluated",
                "accountId": ACCOUNT,
                "queriedPrefixes": ["/aws/vpc/"],
                "hasCloudtrailLinkedGroups": false,
                "regionCount": 2,
                "inScopeGroupCount": 2,
                "anyListError": false,
                "anyUnproven": false,
                "unprotectedGroups": 0,
                "neverExpireGroups": 2,
                "minFiniteRetentionDays": 365,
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
                "queriedPrefixes": ["/aws/vpc/"],
                "hasCloudtrailLinkedGroups": true,
                "regionCount": 2,
                "inScopeGroupCount": 3,
                "anyListError": false,
                "anyUnproven": false,
                "unprotectedGroups": 0,
                "neverExpireGroups": 0,
                "minFiniteRetentionDays": 180,
                "iamRead": true,
                "anyIamPolicyUnread": false,
                "omittedIamHolders": 1
            }),
        ),
    ] {
        let mut tampered = record.clone();
        tampered["outcome"] = json!(outcome);
        tampered["judged"] = forged_judged;
        assert!(
            replayed(
                tampered,
                rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix,
            )
            .is_err(),
            "{label} must be rejected by offline replay"
        );
    }

    // 3. `queriedPrefixes: [] && !hasCloudtrailLinkedGroups && inScopeGroupCount: 1` must be rejected.
    let mut no_ct_fake = cw_log_group_healthy();
    let mut trail = multi_region_trail();
    trail.cloudwatch_logs_log_group_arn = None;
    for region in regions() {
        no_ct_fake.trails.insert(region, Ok(vec![trail.clone()]));
    }
    let unset_prefix_settings = EssentialEightSettings::defaults()
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_group_allow_never_expire(false)
        .with_cw_log_admin_principals(&[&admin_arn()]);
    let (unset_eval, unset_finished) = evaluated(&no_ct_fake, &unset_prefix_settings).await;
    assert_eq!(unset_eval.outcome, Outcome::InsufficientEvidence);
    let unset_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        unset_eval,
        no_ct_fake.now_utc,
        unset_finished,
    );
    let mut forged_scope = serde_json::to_value(&unset_check).unwrap();
    forged_scope["outcome"] = json!("passed");
    forged_scope["judged"] = json!({
        "kind": "evaluated",
        "accountId": ACCOUNT,
        "hasCloudtrailLinkedGroups": false,
        "regionCount": 2,
        "inScopeGroupCount": 1,
        "anyListError": false,
        "anyUnproven": false,
        "unprotectedGroups": 0,
        "neverExpireGroups": 0,
        "minFiniteRetentionDays": 365,
        "iamRead": true,
        "anyIamPolicyUnread": false
    });
    assert!(
        replayed(
            forged_scope,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION.check_prefix,
        )
        .is_err(),
        "empty queriedPrefixes with !hasCloudtrailLinkedGroups and inScopeGroupCount > 0 must be rejected"
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_large_iam_holder_set_fits_portable_export_and_replays() {
    let delete_policy_arn = format!("arn:aws:iam::{ACCOUNT}:policy/cw-delete-logs");
    let delete_policy_doc =
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:DeleteLogGroup","Resource":"*"}]}"#;

    // (a) Unapproved witnesses (~900 roles holding logs:DeleteLogGroup on *):
    //     uncompacted receipt exceeds portable::MAX_BYTES; collect::recorded compacts iamHolders
    //     to fit, preserves Outcome::Failed, sets omittedIamHolders > 0, and verifies offline.
    let mut failing_large = cw_log_group_healthy();
    if let Some(Ok(auth_page)) = failing_large.authorization.get_mut(&None) {
        auth_page.items.push(managed(
            &delete_policy_arn,
            "cw-delete-logs",
            900,
            delete_policy_doc,
        ));
        for i in 0..900usize {
            let role_name =
                format!("cw-log-admin-workload-role-production-env-audit-target-id-{i:04}");
            auth_page.items.push(Authorization::Role(principal(
                &role_name,
                &[&delete_policy_arn],
                Vec::new(),
            )));
        }
    }
    let settings = cw_log_group_settings();
    let (fail_eval, fail_finished) = evaluated(&failing_large, &settings).await;
    assert_eq!(fail_eval.outcome, Outcome::Failed);

    let uncompacted_fail = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        fail_eval.clone(),
        failing_large.now_utc,
        fail_finished,
    );
    assert!(
        !portable::fits("northwind", &uncompacted_fail),
        "uncompacted 900-role CloudWatch receipt must exceed portable::MAX_BYTES"
    );

    let recorded_fail = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        fail_eval,
        failing_large.now_utc,
        fail_finished,
    );
    assert_eq!(recorded_fail.outcome(), Outcome::Failed);
    let verified_fail = verify_portable_bundle(&recorded_fail);
    assert_eq!(verified_fail.outcome, Outcome::Failed);

    let fail_record = serde_json::to_value(&recorded_fail).unwrap();
    let JudgedPayload::Evaluated(fail_judged) =
        serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(
            fail_record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudWatchLogGroupProtectionInputs");
    };
    assert!(fail_judged.omitted_iam_holders > 0);
    assert_eq!(
        fail_judged.iam_holders.len() + fail_judged.omitted_iam_holders,
        901
    );

    // (b) All holders approved (900 users + 900 roles sharing 900 approved short names + priya =
    //     1,801 holders): live evaluation is Passed, uncompacted receipt exceeds MAX_BYTES,
    //     collect::recorded compacts iamHolders to fit, downgrades to InsufficientEvidence with
    //     `judged-iam-holders-compacted`, and verify_judged agrees.
    let mut approved_large = cw_log_group_healthy();
    let mut approved_names: Vec<String> = Vec::with_capacity(901);
    approved_names.push("priya".to_owned());
    if let Some(Ok(auth_page)) = approved_large.authorization.get_mut(&None) {
        auth_page.items.push(managed(
            &delete_policy_arn,
            "cw-delete-logs",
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
        .with_cw_security_log_group_prefixes(&["/aws/vpc/"])
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_group_allow_never_expire(false)
        .with_cw_log_admin_principals(&approved_refs);

    let (pass_eval, pass_finished) = evaluated(&approved_large, &all_approved_settings).await;
    assert_eq!(pass_eval.outcome, Outcome::Passed);

    let uncompacted_pass = collect::result(
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        pass_eval.clone(),
        approved_large.now_utc,
        pass_finished,
    );
    assert!(
        !portable::fits("northwind", &uncompacted_pass),
        "uncompacted 1,801-holder approved CloudWatch receipt must exceed portable::MAX_BYTES"
    );

    let recorded_pass = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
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
        "compacted approved CloudWatch receipt must record judged-iam-holders-compacted"
    );
    let verified_pass = verify_portable_bundle(&recorded_pass);
    assert_eq!(verified_pass.outcome, Outcome::InsufficientEvidence);

    let pass_record = serde_json::to_value(&recorded_pass).unwrap();
    let JudgedPayload::Evaluated(pass_judged) =
        serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(
            pass_record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudWatchLogGroupProtectionInputs");
    };
    assert!(pass_judged.omitted_iam_holders > 0);
    assert_eq!(
        pass_judged.iam_holders.len() + pass_judged.omitted_iam_holders,
        1801
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_expands_policy_variables_in_iam_resources() {
    let settings = cw_log_group_settings();

    // 1. Unresolvable ${aws:PrincipalTag/team} in CloudWatch log-group Resource ARN expands
    //    conservatively to wildcard -> matches protected security log groups -> Fail.
    let mut tag_var_fake = cw_log_group_healthy();
    if let Some(Ok(auth_page)) = tag_var_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "cw-tag-var-tamper",
            &[],
            vec![inline(
                "cw-tag-var",
                &format!(
                    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"logs:DeleteLogGroup","Resource":"arn:aws:logs:{US}:{ACCOUNT}:log-group:/aws/${{aws:PrincipalTag/team}}/*"}}]}}"#
                ),
            )],
        )));
    }
    let (tag_eval, tag_finished) = evaluated(&tag_var_fake, &settings).await;
    assert_eq!(tag_eval.outcome, Outcome::Failed);
    assert!(details(&tag_eval).contains("role cw-tag-var-tamper"));
    assert_eq!(
        replay_eval(
            &tag_var_fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            tag_eval,
            tag_finished
        ),
        Outcome::Failed
    );

    // 2. ${aws:PrincipalAccount} in CloudWatch log-group Resource ARN matches account-scoped group -> Fail.
    let acct_group = format!("/aws/vpc/acct-{ACCOUNT}-flow");
    let mut acct_var_fake = cw_log_group_healthy();
    acct_var_fake.log_groups.insert(
        (US.to_owned(), None),
        page(vec![
            protected_group(US, CLOUDTRAIL_LOG_GROUP, Some(365)),
            protected_group(US, &acct_group, Some(180)),
        ]),
    );
    if let Some(Ok(auth_page)) = acct_var_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "cw-acct-var-tamper",
            &[],
            vec![inline(
                "cw-acct-var",
                &format!(
                    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"logs:PutRetentionPolicy","Resource":"arn:aws:logs:{US}:{ACCOUNT}:log-group:/aws/vpc/acct-${{aws:PrincipalAccount}}-flow:*"}}]}}"#
                ),
            )],
        )));
    }
    let (acct_eval, acct_finished) = evaluated(&acct_var_fake, &settings).await;
    assert_eq!(acct_eval.outcome, Outcome::Failed);
    assert!(details(&acct_eval).contains("role cw-acct-var-tamper"));
    assert_eq!(
        replay_eval(
            &acct_var_fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            acct_eval,
            acct_finished
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_honors_unconditional_iam_deny_only() {
    let settings = cw_log_group_settings();

    // 1. Unconditional IAM Deny (absent Condition and empty {}) clears Allow -> Pass.
    for (role_name, condition_clause) in [
        ("cw-uncond-denied", ""),
        ("cw-empty-cond-denied", r#","Condition":{}"#),
    ] {
        let mut fake = cw_log_group_healthy();
        if let Some(Ok(auth_page)) = fake.authorization.get_mut(&None) {
            auth_page.items.push(Authorization::Role(principal(
                role_name,
                &[],
                vec![
                    inline(
                        "cw-allow-all",
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:*","Resource":"*"}]}"#,
                    ),
                    inline(
                        "cw-deny-security-logs",
                        &format!(
                            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Action":"logs:*","Resource":"arn:aws:logs:*:{ACCOUNT}:log-group:/aws/*"{condition_clause}}}]}}"#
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
            replay_eval(
                &fake,
                rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
                eval,
                finished_at
            ),
            Outcome::Passed
        );
    }

    // 2. Conditional IAM Deny does NOT clear Allow -> Fail.
    let mut cond_fake = cw_log_group_healthy();
    if let Some(Ok(auth_page)) = cond_fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            "cw-cond-denied",
            &[],
            vec![
                inline(
                    "cw-allow-all",
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:*","Resource":"*"}]}"#,
                ),
                inline(
                    "cw-cond-deny-security-logs",
                    &format!(
                        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Action":"logs:*","Resource":"arn:aws:logs:*:{ACCOUNT}:log-group:/aws/*","Condition":{{"StringEquals":{{"aws:PrincipalTag/env":"prod"}}}}}}]}}"#
                    ),
                ),
            ],
        )));
    }
    let (cond_eval, cond_finished) = evaluated(&cond_fake, &settings).await;
    assert_eq!(cond_eval.outcome, Outcome::Failed);
    assert!(details(&cond_eval).contains("role cw-cond-denied"));
    assert_eq!(
        replay_eval(
            &cond_fake,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            cond_eval,
            cond_finished
        ),
        Outcome::Failed
    );
}

#[tokio::test]
async fn cloudwatch_log_group_protection_skipped_log_groups_with_describe_trails_error_replays() {
    let unset_prefix_settings = EssentialEightSettings::defaults()
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_admin_principals(&[&admin_arn()]);

    // 1. One Region fails DescribeTrails (Denied) while the other Region has a trail without a
    //    CloudWatch Logs ARN -> `collect::run_all` skips DescribeLogGroups (`None` path), records
    //    `regionCount > 0` + `anyListError: true`, yields InsufficientEvidence, and replays cleanly.
    let mut partial_fake = cw_log_group_healthy();
    let mut trail_without_cw = multi_region_trail();
    trail_without_cw.cloudwatch_logs_log_group_arn = None;
    partial_fake
        .trails
        .insert(EU.to_owned(), Ok(vec![trail_without_cw]));
    partial_fake
        .trails
        .insert(US.to_owned(), Err(CallError::Denied));

    let (eval, finished_at) = evaluated(&partial_fake, &unset_prefix_settings).await;
    assert_eq!(
        partial_fake.call_count("log_groups"),
        0,
        "DescribeLogGroups must be skipped when prefixes are unset and no trail has a CW ARN"
    );
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        eval,
        partial_fake.now_utc,
        finished_at,
    );
    verify_portable_bundle(&check);
    let record = serde_json::to_value(&check).unwrap();
    let JudgedPayload::Evaluated(judged) =
        serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(
            record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudWatchLogGroupProtectionInputs");
    };
    assert_eq!(judged.region_count, 2);
    assert!(judged.any_list_error);

    // 2. All Regions fail DescribeTrails (Throttled) -> still skips DescribeLogGroups, records
    //    `regionCount == 2`, yields InsufficientEvidence, and replays cleanly offline.
    let mut all_err_fake = cw_log_group_healthy();
    for region in regions() {
        all_err_fake
            .trails
            .insert(region, Err(CallError::Throttled));
    }
    let (all_eval, all_finished) = evaluated(&all_err_fake, &unset_prefix_settings).await;
    assert_eq!(all_err_fake.call_count("log_groups"), 0);
    assert_eq!(all_eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        all_eval
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );
    let all_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        all_eval,
        all_err_fake.now_utc,
        all_finished,
    );
    verify_portable_bundle(&all_check);
    let all_record = serde_json::to_value(&all_check).unwrap();
    let JudgedPayload::Evaluated(all_judged) =
        serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(
            all_record["judged"].clone(),
        )
        .unwrap()
    else {
        panic!("expected evaluated CloudWatchLogGroupProtectionInputs");
    };
    assert_eq!(all_judged.region_count, 2);
    assert!(all_judged.any_list_error);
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
            protected_group(US, VPC_FLOW_LOG_GROUP, Some(180)),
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

    let (eval, finished_at) = evaluated(&failing, &settings).await;
    assert_eq!(eval.outcome, Outcome::Failed);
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
    let serialized = serde_json::to_string(&check).unwrap();
    for secret in secrets {
        assert!(
            !serialized.contains(secret),
            "failing CloudWatch receipt must not leak secret substring {secret}"
        );
    }
}
