//! Contract, fixture, pagination, error-classification, parameter-validation, and offline replay
//! tests for `aws-cloudwatch-server-log-forwarding-and-alerts` (`ISM-1906`, `ISM-1907`, IAN-498).

use chrono::{DateTime, Utc};

use super::{
    ACCOUNT, AlarmMetricRef, CallError, CloudWatchMetricAlarm, CoverageReason, CoverageState, EU,
    Ec2Instance, EssentialEightSettings, Fake, LogGroup, LogMetricFilter, LogSubscriptionFilter,
    MetricTransformation, Outcome, Page, PasswordStandard, RuleIdentity, SERVER_LOG_GROUP,
    SsmAssociation, US, collect, details, healthy, lease, page, regions, replayed, rules,
    settled_with,
};
use crate::{
    aws_connector::essential_eight_settings::{
        REQUIRED_METRIC_FILTER_ALARMS, SERVER_LOG_GROUPS, SIEM_DESTINATION_ARNS,
        valid_cw_filter_or_alarm_name, valid_cw_log_group_name_or_prefix,
        valid_siem_destination_arn_pattern,
    },
    connector_contract::portable,
};

const RULE: RuleIdentity = rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS;
const FILTER_NAME: &str = "UnauthorizedServerEvents";
const ALARM_NAME: &str = "ServerSecurityEventAlert";
const METRIC_NAME: &str = "UnauthorizedServerEventCount";
const METRIC_NAMESPACE: &str = "Security/ServerLogs";
const FILTER_PATTERN: &str = "{ $.eventType = \"SecurityAlert\" }";

fn siem_arn(region: &str) -> String {
    format!("arn:aws:firehose:{region}:{ACCOUNT}:deliverystream/central-siem")
}

fn siem_prefix(region: &str) -> String {
    format!("arn:aws:firehose:{region}:{ACCOUNT}:deliverystream/*")
}

fn alarm_topic_arn(region: &str) -> String {
    format!("arn:aws:sns:{region}:{ACCOUNT}:security-alerts")
}

fn server_log_group(region: &str, name: &str, retention_days: Option<i32>) -> LogGroup {
    LogGroup {
        name: name.to_owned(),
        retention_days,
        arn: Some(format!(
            "arn:aws:logs:{region}:{ACCOUNT}:log-group:{name}:*"
        )),
        deletion_protection_enabled: Some(true),
        kms_key_id: Some(format!(
            "arn:aws:kms:{region}:{ACCOUNT}:key/12345678-1234-1234-1234-1234567890ab"
        )),
    }
}

/// Ensures `SERVER_LOG_GROUP` (with 90-day retention) is present in every Region of `fake`,
/// independent of what other rules' healthy fixtures seed.
fn server_logs_healthy() -> Fake {
    let mut fake = healthy();
    for region in regions() {
        let key = (region.clone(), None);
        let mut existing = match fake.log_groups.get(&key) {
            Some(Ok(p)) => p.items.clone(),
            _ => Vec::new(),
        };
        if !existing.iter().any(|g| g.name == SERVER_LOG_GROUP) {
            existing.push(server_log_group(&region, SERVER_LOG_GROUP, Some(90)));
        }
        fake.log_groups.insert(key, page(existing));
    }
    fake
}

fn siem_settings() -> EssentialEightSettings {
    let eu_arn = siem_arn(EU);
    let us_arn = siem_arn(US);
    EssentialEightSettings::defaults()
        .with_server_log_groups(&[SERVER_LOG_GROUP])
        .with_siem_destination_arns(&[&eu_arn, &us_arn])
}

fn metric_alarm_settings(required: &[&str]) -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_server_log_groups(&[SERVER_LOG_GROUP])
        .with_required_metric_filter_alarms(required)
}

fn wire_metric_filter_and_alarm(fake: &mut Fake, actions_enabled: Option<bool>, actions: bool) {
    for region in regions() {
        fake.log_subscription_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            page(Vec::new()),
        );
        fake.log_metric_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            page(vec![LogMetricFilter {
                filter_name: FILTER_NAME.to_owned(),
                log_group_name: SERVER_LOG_GROUP.to_owned(),
                filter_pattern: Some(FILTER_PATTERN.to_owned()),
                metric_transformations: vec![MetricTransformation {
                    metric_name: METRIC_NAME.to_owned(),
                    metric_namespace: METRIC_NAMESPACE.to_owned(),
                }],
            }]),
        );
        fake.cloudwatch_metric_alarms.insert(
            (region.clone(), None),
            page(vec![CloudWatchMetricAlarm {
                alarm_name: ALARM_NAME.to_owned(),
                actions_enabled,
                alarm_actions: if actions {
                    vec![alarm_topic_arn(&region)]
                } else {
                    Vec::new()
                },
                metrics: vec![AlarmMetricRef {
                    metric_name: METRIC_NAME.to_owned(),
                    namespace: METRIC_NAMESPACE.to_owned(),
                }],
            }]),
        );
    }
}

async fn evaluate(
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
        .find(|(identity, _)| identity.id == RULE.id)
        .expect("aws-cloudwatch-server-log-forwarding-and-alerts evaluated")
        .1;
    (eval, finished_at)
}

#[tokio::test]
async fn siem_subscription_filter_exact_and_prefix_pass_and_report_ec2_exposure() {
    let fake = server_logs_healthy();
    let settings = siem_settings();

    assert_eq!(
        settled_with(&fake, RULE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let (eval, _) = evaluate(&fake, &settings).await;
    let text = details(&eval);
    assert!(
        text.contains("1 internet-facing (ISM-1906)")
            && text.contains("1 non-internet-facing (ISM-1907)"),
        "expected EC2 exposure split in observations, got: {text}"
    );
    assert!(
        text.contains("AmazonCloudWatch-ManageAgent")
            && text.contains("retentionInDays=90")
            && text.contains(&siem_arn(EU))
            && text.contains(&siem_arn(US)),
        "expected ManageAgent, retention, and SIEM destination ARNs in observations, got: {text}"
    );
    assert!(
        fake.log_event_windows.lock().unwrap().is_empty(),
        "server log forwarding check must never invoke logs:FilterLogEvents"
    );

    // Trailing wildcard SIEM destination ARN prefixes also pass.
    let eu_prefix = siem_prefix(EU);
    let us_prefix = siem_prefix(US);
    let prefix_settings = EssentialEightSettings::defaults()
        .with_server_log_groups(&["/aws/ec2/"])
        .with_siem_destination_arns(&[&eu_prefix, &us_prefix]);
    assert_eq!(
        settled_with(&fake, RULE, &prefix_settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn metric_filter_alarm_wiring_passes_by_filter_name_alarm_name_and_multi_metric() {
    let mut fake = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut fake, Some(true), true);

    // Match by metric filter name.
    let by_filter = metric_alarm_settings(&[FILTER_NAME]);
    assert_eq!(
        settled_with(&fake, RULE, &by_filter).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let (eval, _) = evaluate(&fake, &by_filter).await;
    let text = details(&eval);
    assert!(
        text.contains(FILTER_NAME)
            && text.contains(ALARM_NAME)
            && text.contains("ActionsEnabled=true")
            && text.contains(&alarm_topic_arn(US)),
        "expected metric filter, alarm name, ActionsEnabled, and AlarmActions in observations, got: {text}"
    );

    // Match by CloudWatch alarm name on a multi-metric alarm.
    for region in regions() {
        fake.cloudwatch_metric_alarms.insert(
            (region.clone(), None),
            page(vec![CloudWatchMetricAlarm {
                alarm_name: ALARM_NAME.to_owned(),
                actions_enabled: Some(true),
                alarm_actions: vec![alarm_topic_arn(&region)],
                metrics: vec![
                    AlarmMetricRef {
                        metric_name: "OtherMetric".to_owned(),
                        namespace: "Custom/Other".to_owned(),
                    },
                    AlarmMetricRef {
                        metric_name: METRIC_NAME.to_owned(),
                        namespace: METRIC_NAMESPACE.to_owned(),
                    },
                ],
            }]),
        );
    }
    let by_alarm = metric_alarm_settings(&[ALARM_NAME]);
    assert_eq!(
        settled_with(&fake, RULE, &by_alarm).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // When both SIEM and metric-filter alarms are configured, either path satisfies the log group.
    let eu_arn = siem_arn(EU);
    let us_arn = siem_arn(US);
    let dual_settings = EssentialEightSettings::defaults()
        .with_server_log_groups(&[SERVER_LOG_GROUP])
        .with_siem_destination_arns(&[&eu_arn, &us_arn])
        .with_required_metric_filter_alarms(&[FILTER_NAME]);
    assert_eq!(
        settled_with(&fake, RULE, &dual_settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn alternate_shipper_and_zero_running_ec2_handle_ssm_manage_agent_correctly() {
    let mut fake = server_logs_healthy();
    for region in regions() {
        fake.ssm_associations
            .insert((region, None), page(Vec::new()));
    }

    // Default verify_ssm_manage_agent=true fails when running EC2 exists without ManageAgent.
    let default_settings = siem_settings();
    assert_eq!(
        settled_with(&fake, RULE, &default_settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Declaring an alternate shipper (verify_ssm_manage_agent=false) passes.
    let alt_shipper = siem_settings().with_verify_ssm_manage_agent(false);
    assert_eq!(
        settled_with(&fake, RULE, &alt_shipper).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let (eval, _) = evaluate(&fake, &alt_shipper).await;
    assert!(details(&eval).contains("alternate log shipper"));

    // With only stopped EC2 instances, ManageAgent is not required even when verify=true.
    for region in regions() {
        fake.ec2_instances.insert(
            (region, None),
            page(vec![Ec2Instance {
                id: "i-0stopped000000001".to_owned(),
                running: false,
                public_ip: true,
                is_windows: false,
            }]),
        );
    }
    assert_eq!(
        settled_with(&fake, RULE, &default_settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn confirmed_no_server_log_groups_is_not_applicable_without_ec2_and_fails_with_ec2() {
    let mut fake = server_logs_healthy();
    let none_settings = EssentialEightSettings::defaults().with_no_server_log_groups();

    // Running EC2 servers present -> confirming zero server log groups fails.
    assert_eq!(
        settled_with(&fake, RULE, &none_settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Zero running EC2 across all Regions -> NotApplicable.
    for region in regions() {
        fake.ec2_instances.insert((region, None), page(Vec::new()));
    }
    assert_eq!(
        settled_with(&fake, RULE, &none_settings).await,
        (Outcome::NotApplicable, CoverageState::Complete, Vec::new())
    );

    // Unreadable EC2 in one Region -> InsufficientEvidence, never NotApplicable.
    fake.ec2_instances
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&fake, RULE, &none_settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn missing_log_group_missing_retention_or_unapproved_siem_fails() {
    let settings = siem_settings();

    // Missing configured log group in one Region -> Failed.
    let mut missing_group = server_logs_healthy();
    missing_group
        .log_groups
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled_with(&missing_group, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Missing retentionInDays (None / Never Expire) -> Failed.
    let mut no_retention = server_logs_healthy();
    no_retention.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![server_log_group(EU, SERVER_LOG_GROUP, None)]),
    );
    assert_eq!(
        settled_with(&no_retention, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Non-positive retentionInDays (0) -> Failed.
    let mut zero_retention = server_logs_healthy();
    zero_retention.log_groups.insert(
        (EU.to_owned(), None),
        page(vec![server_log_group(EU, SERVER_LOG_GROUP, Some(0))]),
    );
    assert_eq!(
        settled_with(&zero_retention, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Unapproved subscription filter destination ARN -> Failed.
    let mut wrong_siem = server_logs_healthy();
    wrong_siem.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        page(vec![LogSubscriptionFilter {
            filter_name: "other-stream".to_owned(),
            log_group_name: SERVER_LOG_GROUP.to_owned(),
            filter_pattern: Some(String::new()),
            destination_arn: format!(
                "arn:aws:firehose:{US}:{ACCOUNT}:deliverystream/unapproved-sink"
            ),
        }]),
    );
    assert_eq!(
        settled_with(&wrong_siem, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn disabled_empty_or_unlinked_alarm_fails_and_omitted_actions_enabled_is_insufficient() {
    let settings = metric_alarm_settings(&[FILTER_NAME]);

    // ActionsEnabled == false -> Failed.
    let mut disabled = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut disabled, Some(false), true);
    assert_eq!(
        settled_with(&disabled, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let (eval, _) = evaluate(&disabled, &settings).await;
    assert!(details(&eval).contains("ActionsEnabled=false"));

    // Empty AlarmActions -> Failed.
    let mut empty_actions = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut empty_actions, Some(true), false);
    assert_eq!(
        settled_with(&empty_actions, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let (eval, _) = evaluate(&empty_actions, &settings).await;
    assert!(details(&eval).contains("no AlarmActions"));

    // Alarm monitors unrelated metric -> Failed.
    let mut unlinked = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut unlinked, Some(true), true);
    for region in regions() {
        unlinked.cloudwatch_metric_alarms.insert(
            (region.clone(), None),
            page(vec![CloudWatchMetricAlarm {
                alarm_name: ALARM_NAME.to_owned(),
                actions_enabled: Some(true),
                alarm_actions: vec![alarm_topic_arn(&region)],
                metrics: vec![AlarmMetricRef {
                    metric_name: "CPUUtilization".to_owned(),
                    namespace: "AWS/EC2".to_owned(),
                }],
            }]),
        );
    }
    assert_eq!(
        settled_with(&unlinked, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // ActionsEnabled omitted with non-empty actions -> InsufficientEvidence (never Pass).
    let mut omitted = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut omitted, None, true);
    assert_eq!(
        settled_with(&omitted, RULE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
}

#[tokio::test]
async fn ssm_manage_agent_failed_or_pending_status_behaves_strictly() {
    let settings = siem_settings();

    let mut failed_assoc = server_logs_healthy();
    failed_assoc.ssm_associations.insert(
        (US.to_owned(), None),
        page(vec![SsmAssociation {
            id: "assoc-cw-failed".to_owned(),
            name: "AmazonCloudWatch-ManageAgent".to_owned(),
            overview_status: Some("Failed".to_owned()),
        }]),
    );
    assert_eq!(
        settled_with(&failed_assoc, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    let mut pending_assoc = server_logs_healthy();
    pending_assoc.ssm_associations.insert(
        (US.to_owned(), None),
        page(vec![SsmAssociation {
            id: "assoc-cw-pending".to_owned(),
            name: "AmazonCloudWatch-ManageAgent".to_owned(),
            overview_status: Some("Pending".to_owned()),
        }]),
    );
    assert_eq!(
        settled_with(&pending_assoc, RULE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
}

#[tokio::test]
async fn unset_operator_parameters_yield_insufficient_evidence_and_preserve_real_failures() {
    let fake = server_logs_healthy();

    // Unset server_log_groups -> InsufficientEvidence + SettingNotSet.
    let unset_all = EssentialEightSettings::defaults();
    assert_eq!(
        settled_with(&fake, RULE, &unset_all).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::SettingNotSet]
        )
    );
    let (eval, _) = evaluate(&fake, &unset_all).await;
    assert!(eval.blocking_settings.contains(&SERVER_LOG_GROUPS.key));
    assert!(eval.blocking_settings.contains(&SIEM_DESTINATION_ARNS.key));
    assert!(
        eval.blocking_settings
            .contains(&REQUIRED_METRIC_FILTER_ALARMS.key)
    );

    // server_log_groups set, neither SIEM nor required alarms configured -> InsufficientEvidence.
    let missing_targets =
        EssentialEightSettings::defaults().with_server_log_groups(&[SERVER_LOG_GROUP]);
    assert_eq!(
        settled_with(&fake, RULE, &missing_targets).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SettingNotSet]
        )
    );

    // Explicitly confirming none for both SIEM and required alarms still yields InsufficientEvidence.
    let both_none = EssentialEightSettings::defaults()
        .with_server_log_groups(&[SERVER_LOG_GROUP])
        .with_no_siem_destination_arns()
        .with_no_required_metric_filter_alarms();
    assert_eq!(
        settled_with(&fake, RULE, &both_none).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SettingNotSet]
        )
    );

    // Real retention failure still fails even when routing targets are unset.
    let mut no_retention = server_logs_healthy();
    no_retention.log_groups.insert(
        (US.to_owned(), None),
        page(vec![server_log_group(US, SERVER_LOG_GROUP, None)]),
    );
    assert_eq!(
        settled_with(&no_retention, RULE, &missing_targets).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn api_errors_403_429_500_and_truncated_or_looping_pagination_never_pass() {
    let siem_cfg = siem_settings();
    let alarm_cfg = metric_alarm_settings(&[FILTER_NAME]);

    // 403 on logs:DescribeSubscriptionFilters.
    let mut sub_denied = server_logs_healthy();
    sub_denied.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled_with(&sub_denied, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Even when both SIEM and alarms are configured, 403 on DescribeSubscriptionFilters yields
    // InsufficientEvidence rather than falsely failing on missing alarms.
    let eu_arn = siem_arn(EU);
    let us_arn = siem_arn(US);
    let dual_cfg = EssentialEightSettings::defaults()
        .with_server_log_groups(&[SERVER_LOG_GROUP])
        .with_siem_destination_arns(&[&eu_arn, &us_arn])
        .with_required_metric_filter_alarms(&[FILTER_NAME]);
    assert_eq!(
        settled_with(&sub_denied, RULE, &dual_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // 429 beyond retry budget on logs:DescribeSubscriptionFilters.
    let mut sub_throttled = server_logs_healthy();
    sub_throttled.log_subscription_filters.insert(
        (EU.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled_with(&sub_throttled, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // 403 on logs:DescribeMetricFilters.
    let mut metric_denied = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut metric_denied, Some(true), true);
    metric_denied.log_metric_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled_with(&metric_denied, RULE, &alarm_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // 403 & 429 on cloudwatch:DescribeAlarms.
    let mut alarms_denied = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut alarms_denied, Some(true), true);
    alarms_denied
        .cloudwatch_metric_alarms
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&alarms_denied, RULE, &alarm_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    let mut alarms_throttled = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut alarms_throttled, Some(true), true);
    alarms_throttled
        .cloudwatch_metric_alarms
        .insert((EU.to_owned(), None), Err(CallError::Throttled));
    assert_eq!(
        settled_with(&alarms_throttled, RULE, &alarm_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // 5xx Unavailable on logs:DescribeLogGroups.
    let mut lg_unavailable = server_logs_healthy();
    lg_unavailable
        .log_groups
        .insert((US.to_owned(), None), Err(CallError::Unavailable));
    assert_eq!(
        settled_with(&lg_unavailable, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );

    // 403 on ssm:ListAssociations and ec2:DescribeInstances.
    let mut ssm_denied = server_logs_healthy();
    ssm_denied
        .ssm_associations
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&ssm_denied, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    let mut ec2_denied = server_logs_healthy();
    ec2_denied
        .ec2_instances
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&ec2_denied, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // All reads denied across every Region -> Unknown coverage + MissingPermission.
    let mut all_denied = server_logs_healthy();
    for region in regions() {
        all_denied
            .ec2_instances
            .insert((region.clone(), None), Err(CallError::Denied));
        all_denied
            .log_groups
            .insert((region, None), Err(CallError::Denied));
    }
    assert_eq!(
        settled_with(&all_denied, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Truncated pagination: page 1 has a matching filter + nextToken, page 2 fails -> InsufficientEvidence.
    let mut truncated = server_logs_healthy();
    truncated.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Ok(Page {
            items: vec![LogSubscriptionFilter {
                filter_name: "siem-forward".to_owned(),
                log_group_name: SERVER_LOG_GROUP.to_owned(),
                filter_pattern: Some(String::new()),
                destination_arn: siem_arn(US),
            }],
            next: Some("page-2".to_owned()),
        }),
    );
    truncated.log_subscription_filters.insert(
        (
            US.to_owned(),
            SERVER_LOG_GROUP.to_owned(),
            Some("page-2".to_owned()),
        ),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled_with(&truncated, RULE, &siem_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // Looping nextToken on DescribeAlarms terminates safely as Unavailable (InsufficientEvidence).
    let mut looping = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut looping, Some(true), true);
    looping.cloudwatch_metric_alarms.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("loop-token".to_owned()),
        }),
    );
    looping.cloudwatch_metric_alarms.insert(
        (US.to_owned(), Some("loop-token".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("loop-token".to_owned()),
        }),
    );
    assert_eq!(
        settled_with(&looping, RULE, &alarm_cfg).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

#[tokio::test]
async fn multi_page_pagination_succeeds_for_subscription_filters_metric_filters_and_alarms() {
    // Subscription filter on page 2.
    let mut sub_paged = server_logs_healthy();
    sub_paged.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("sub-p2".to_owned()),
        }),
    );
    sub_paged.log_subscription_filters.insert(
        (
            US.to_owned(),
            SERVER_LOG_GROUP.to_owned(),
            Some("sub-p2".to_owned()),
        ),
        page(vec![LogSubscriptionFilter {
            filter_name: "siem-page-2".to_owned(),
            log_group_name: SERVER_LOG_GROUP.to_owned(),
            filter_pattern: Some(String::new()),
            destination_arn: siem_arn(US),
        }]),
    );
    assert_eq!(
        settled_with(&sub_paged, RULE, &siem_settings()).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Metric filter on page 2 AND matching CloudWatch alarm on page 2.
    let mut alarm_paged = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut alarm_paged, Some(true), true);
    alarm_paged.log_metric_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("mf-p2".to_owned()),
        }),
    );
    alarm_paged.log_metric_filters.insert(
        (
            US.to_owned(),
            SERVER_LOG_GROUP.to_owned(),
            Some("mf-p2".to_owned()),
        ),
        page(vec![LogMetricFilter {
            filter_name: FILTER_NAME.to_owned(),
            log_group_name: SERVER_LOG_GROUP.to_owned(),
            filter_pattern: Some(FILTER_PATTERN.to_owned()),
            metric_transformations: vec![MetricTransformation {
                metric_name: METRIC_NAME.to_owned(),
                metric_namespace: METRIC_NAMESPACE.to_owned(),
            }],
        }]),
    );
    alarm_paged.cloudwatch_metric_alarms.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("cw-p2".to_owned()),
        }),
    );
    alarm_paged.cloudwatch_metric_alarms.insert(
        (US.to_owned(), Some("cw-p2".to_owned())),
        page(vec![CloudWatchMetricAlarm {
            alarm_name: ALARM_NAME.to_owned(),
            actions_enabled: Some(true),
            alarm_actions: vec![alarm_topic_arn(US)],
            metrics: vec![AlarmMetricRef {
                metric_name: METRIC_NAME.to_owned(),
                namespace: METRIC_NAMESPACE.to_owned(),
            }],
        }]),
    );
    assert_eq!(
        settled_with(&alarm_paged, RULE, &metric_alarm_settings(&[FILTER_NAME])).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn receipts_replay_offline_reject_tampering_and_never_leak_credentials_or_log_payloads() {
    let siem_cfg = siem_settings();
    let alarm_cfg = metric_alarm_settings(&[FILTER_NAME]);
    let unset_cfg = EssentialEightSettings::defaults();
    let none_cfg = EssentialEightSettings::defaults().with_no_server_log_groups();

    let siem_pass = server_logs_healthy();

    let mut alarm_pass = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut alarm_pass, Some(true), true);

    let mut retention_fail = server_logs_healthy();
    retention_fail.log_groups.insert(
        (US.to_owned(), None),
        page(vec![server_log_group(US, SERVER_LOG_GROUP, None)]),
    );

    let mut disabled_fail = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut disabled_fail, Some(false), true);

    let mut denied_insufficient = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut denied_insufficient, Some(true), true);
    denied_insufficient
        .cloudwatch_metric_alarms
        .insert((US.to_owned(), None), Err(CallError::Denied));

    let mut no_ec2 = server_logs_healthy();
    for region in regions() {
        no_ec2
            .ec2_instances
            .insert((region, None), page(Vec::new()));
    }

    let cases: [(&str, &Fake, &EssentialEightSettings, Outcome); 7] = [
        ("siem-pass", &siem_pass, &siem_cfg, Outcome::Passed),
        ("alarm-pass", &alarm_pass, &alarm_cfg, Outcome::Passed),
        (
            "retention-fail",
            &retention_fail,
            &siem_cfg,
            Outcome::Failed,
        ),
        ("disabled-fail", &disabled_fail, &alarm_cfg, Outcome::Failed),
        (
            "unset-insufficient",
            &siem_pass,
            &unset_cfg,
            Outcome::InsufficientEvidence,
        ),
        (
            "denied-insufficient",
            &denied_insufficient,
            &alarm_cfg,
            Outcome::InsufficientEvidence,
        ),
        (
            "none-not-applicable",
            &no_ec2,
            &none_cfg,
            Outcome::NotApplicable,
        ),
    ];

    let region_list = regions();
    for (label, fake, cfg, expected_outcome) in cases {
        let (eval, finished_at) = evaluate(fake, cfg).await;
        assert!(
            eval.facts.iter().all(|f| !f.key.starts_with("setting-")),
            "{label}: evaluation fact keys must not start with setting-"
        );

        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &region_list,
            RULE,
            eval,
            fake.now_utc,
            finished_at,
        );
        assert_eq!(check.outcome(), expected_outcome, "{label}");
        assert!(
            portable::fits("northwind", &check),
            "{label}: receipt must fit within portable::MAX_BYTES"
        );

        let record = serde_json::to_value(&check).unwrap();
        let serialized = serde_json::to_string(&record).unwrap();
        for forbidden in [
            "AWS_SECRET_ACCESS_KEY",
            "x-amz-security-token",
            "Signature=",
            "FilterLogEvents",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "{label}: receipt must not contain {forbidden}"
            );
        }

        let verified = replayed(record.clone(), RULE.check_prefix).unwrap();
        assert_eq!(verified.outcome, expected_outcome, "{label}");

        // Tampering outcome must be rejected by the offline judge.
        let mut tampered_outcome = record.clone();
        tampered_outcome["outcome"] = serde_json::json!(if expected_outcome == Outcome::Passed {
            "failed"
        } else {
            "passed"
        });
        assert!(
            replayed(tampered_outcome, RULE.check_prefix).is_err(),
            "{label}: tampered outcome must be rejected"
        );

        // Tampering judged settings mirror must be rejected by consistency validation.
        let mut tampered_judged = record;
        let evaluated = tampered_judged
            .get_mut("judged")
            .and_then(serde_json::Value::as_object_mut)
            .expect("judged object present on receipt");
        assert_eq!(
            evaluated.get("kind").and_then(serde_json::Value::as_str),
            Some("evaluated"),
            "{label}: expected internally tagged evaluated payload"
        );
        let flipped = !evaluated
            .get("queriedVerifySsmManageAgent")
            .and_then(serde_json::Value::as_bool)
            .expect("queriedVerifySsmManageAgent bool present");
        evaluated.insert(
            "queriedVerifySsmManageAgent".to_owned(),
            serde_json::json!(flipped),
        );
        assert!(
            replayed(tampered_judged, RULE.check_prefix).is_err(),
            "{label}: tampered judged settings mirror must be rejected"
        );
    }

    // Unreadable run (e.g. DescribeRegions denied before per-Region reads) replays to InsufficientEvidence.
    let unreadable_eval = collect::Evaluation::unreadable_for(
        RULE.id,
        "EC2 DescribeRegions",
        CallError::Denied,
        &siem_cfg,
        &super::identity_center::healthy_settings(),
    );
    let unreadable_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        RULE,
        unreadable_eval,
        siem_pass.now_utc,
        siem_pass.now_utc,
    );
    let unreadable_record = serde_json::to_value(&unreadable_check).unwrap();
    assert_eq!(
        replayed(unreadable_record, RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn parameter_validators_enforce_aws_bounds_and_arn_structure() {
    // Server log group names / prefixes.
    assert!(valid_cw_log_group_name_or_prefix("/aws/ec2/server-events"));
    assert!(valid_cw_log_group_name_or_prefix("/aws/ec2/"));
    assert!(valid_cw_log_group_name_or_prefix("prod.server_log-01#eu"));
    assert!(!valid_cw_log_group_name_or_prefix(""));
    assert!(!valid_cw_log_group_name_or_prefix("/aws/ec2/*"));
    assert!(!valid_cw_log_group_name_or_prefix("/aws/ec2/bad space"));
    assert!(!valid_cw_log_group_name_or_prefix(&"a".repeat(513)));

    // SIEM destination ARN patterns (must include valid non-empty region and 12-digit account).
    assert!(valid_siem_destination_arn_pattern(
        "arn:aws:firehose:us-east-1:111122223333:deliverystream/central-siem"
    ));
    assert!(valid_siem_destination_arn_pattern(
        "arn:aws:firehose:eu-west-1:111122223333:deliverystream/*"
    ));
    assert!(valid_siem_destination_arn_pattern(
        "arn:aws-us-gov:kinesis:us-gov-west-1:111122223333:stream/siem-*"
    ));
    assert!(valid_siem_destination_arn_pattern(
        "arn:aws:lambda:ap-southeast-2:111122223333:function:ship-to-siem"
    ));
    assert!(!valid_siem_destination_arn_pattern("arn:aws:firehose:::*"));
    assert!(!valid_siem_destination_arn_pattern(
        "arn:aws:firehose::111122223333:deliverystream/siem"
    ));
    assert!(!valid_siem_destination_arn_pattern(
        "arn:aws:firehose:us-east-1:12345:deliverystream/siem"
    ));
    assert!(!valid_siem_destination_arn_pattern(
        "arn:aws:firehose:us-east-1:111122223333:deliverystream/*/extra"
    ));
    assert!(!valid_siem_destination_arn_pattern(
        "arn:aws:firehose:us-east-1:111122223333:deliverystream/siem?q=1"
    ));

    // Metric filter and CloudWatch alarm names.
    assert!(valid_cw_filter_or_alarm_name("UnauthorizedServerEvents"));
    assert!(valid_cw_filter_or_alarm_name(
        "High Auth Failure Rate (EC2)"
    ));
    assert!(!valid_cw_filter_or_alarm_name(""));
    assert!(!valid_cw_filter_or_alarm_name("bad:colon"));
    assert!(!valid_cw_filter_or_alarm_name("bad*wildcard"));
    assert!(!valid_cw_filter_or_alarm_name("bad\nnewline"));
    assert!(!valid_cw_filter_or_alarm_name(&"x".repeat(513)));
}
