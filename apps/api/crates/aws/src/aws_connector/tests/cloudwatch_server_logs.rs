//! Contract, fixture, pagination, error-classification, parameter-validation, and offline replay
//! tests for `aws-cloudwatch-server-log-forwarding-and-alerts` (`ISM-1906`, `ISM-1907`).

use super::{
    ACCOUNT, AlarmMetricRef, CallError, CloudWatchMetricAlarm, CoverageReason, CoverageState, EU,
    ElbTarget, EssentialEightSettings, Fake, LogGroup, LogMetricFilter, LogSubscriptionFilter,
    MetricTransformation, Outcome, Page, RuleIdentity, SERVER_LOG_GROUP, SsmAssociation, US,
    collect, details, eval_rule,
    fixtures::{
        WIN_INSTANCE_ID, classic_lb, composite_alarm, ec2_instance, elb_v2_lb, elb_v2_tg,
        log_metric_filter, metric_alarm, protected_log_group, running_ec2_with_private_ips,
        subscription_filter, wire_elb_v2_targets,
    },
    healthy, page, regions, replay_eval, replayed, rules, settled_with,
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
    protected_log_group(
        region,
        name,
        retention_days,
        Some(format!(
            "arn:aws:kms:{region}:{ACCOUNT}:key/12345678-1234-1234-1234-1234567890ab"
        )),
    )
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
            page(vec![log_metric_filter(
                FILTER_NAME,
                SERVER_LOG_GROUP,
                Some(FILTER_PATTERN),
                METRIC_NAME,
                METRIC_NAMESPACE,
                &[],
            )]),
        );
        fake.cloudwatch_metric_alarms.insert(
            (region.clone(), None),
            page(vec![metric_alarm(
                ALARM_NAME,
                actions_enabled,
                if actions {
                    vec![alarm_topic_arn(&region)]
                } else {
                    Vec::new()
                },
                METRIC_NAME,
                METRIC_NAMESPACE,
                &[],
            )]),
        );
    }
}

#[tokio::test]
async fn siem_subscription_filter_exact_and_prefix_pass_and_report_ec2_exposure() {
    let fake = server_logs_healthy();
    let settings = siem_settings();

    assert_eq!(
        settled_with(&fake, RULE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let (eval, _) = eval_rule(&fake, &settings, RULE).await;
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
    let (eval, _) = eval_rule(&fake, &by_filter, RULE).await;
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
                        dimension_names: Vec::new(),
                    },
                    AlarmMetricRef {
                        metric_name: METRIC_NAME.to_owned(),
                        namespace: METRIC_NAMESPACE.to_owned(),
                        dimension_names: Vec::new(),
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
    let (eval, _) = eval_rule(&fake, &alt_shipper, RULE).await;
    assert!(details(&eval).contains("alternate log shipper"));

    // With only stopped EC2 instances, ManageAgent is not required even when verify=true.
    for region in regions() {
        fake.ec2_instances.insert(
            (region, None),
            page(vec![ec2_instance(
                "i-0stopped000000001",
                false,
                true,
                false,
            )]),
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
        page(vec![subscription_filter(
            "other-stream",
            SERVER_LOG_GROUP,
            format!("arn:aws:firehose:{US}:{ACCOUNT}:deliverystream/unapproved-sink"),
        )]),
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
    let (eval, _) = eval_rule(&disabled, &settings, RULE).await;
    assert!(details(&eval).contains("ActionsEnabled=false"));

    // Empty AlarmActions -> Failed.
    let mut empty_actions = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut empty_actions, Some(true), false);
    assert_eq!(
        settled_with(&empty_actions, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let (eval, _) = eval_rule(&empty_actions, &settings, RULE).await;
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
                    dimension_names: Vec::new(),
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
    let (eval, _) = eval_rule(&fake, &unset_all, RULE).await;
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
                dimension_names: Vec::new(),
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
                dimension_names: Vec::new(),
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
        let (eval, finished_at) = eval_rule(fake, cfg, RULE).await;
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
        assert!(
            !serialized.contains("FilterLogEvents"),
            "{label}: receipt must never invoke or reference FilterLogEvents"
        );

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

    // Metric filter and CloudWatch alarm names (1..=512 trimmed non-control chars; `:` and `*`
    // are legal CloudWatch alarm name characters).
    assert!(valid_cw_filter_or_alarm_name("UnauthorizedServerEvents"));
    assert!(valid_cw_filter_or_alarm_name(
        "High Auth Failure Rate (EC2)"
    ));
    assert!(valid_cw_filter_or_alarm_name("prod:ssh-brute-force"));
    assert!(valid_cw_filter_or_alarm_name("cis:root*login"));
    assert!(valid_cw_filter_or_alarm_name(&"x".repeat(512)));
    assert!(!valid_cw_filter_or_alarm_name(""));
    assert!(!valid_cw_filter_or_alarm_name(" leading-space"));
    assert!(!valid_cw_filter_or_alarm_name("trailing-space "));
    assert!(!valid_cw_filter_or_alarm_name("bad\nnewline"));
    assert!(!valid_cw_filter_or_alarm_name("bad\x00nul"));
    assert!(!valid_cw_filter_or_alarm_name(&"x".repeat(513)));
}

#[tokio::test]
async fn multi_region_active_ec2_passes_with_idle_zero_ec2_region_without_log_groups() {
    let settings = siem_settings();

    // Case 1: us-east-1 has running EC2 + compliant /aws/ec2/server-events log group + SIEM +
    // healthy ManageAgent; eu-west-1 has 0 running EC2 and NO log groups -> Passed + replay agrees.
    let mut idle_eu = server_logs_healthy();
    idle_eu
        .ec2_instances
        .insert((EU.to_owned(), None), page(Vec::new()));
    idle_eu
        .log_groups
        .insert((EU.to_owned(), None), page(Vec::new()));
    idle_eu
        .ssm_associations
        .insert((EU.to_owned(), None), page(Vec::new()));
    let (eval, finished_at) = eval_rule(&idle_eu, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(
        settled_with(&idle_eu, RULE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    assert_eq!(
        replay_eval(&idle_eu, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // Case 2: Both Regions have 0 running EC2 and zero matching log groups anywhere -> Failed with
    // account-level cw-server-log-groups-matched fact + replay agrees.
    let mut no_groups_anywhere = server_logs_healthy();
    for region in regions() {
        no_groups_anywhere
            .ec2_instances
            .insert((region.clone(), None), page(Vec::new()));
        no_groups_anywhere
            .log_groups
            .insert((region, None), page(Vec::new()));
    }
    let (eval, finished_at) = eval_rule(&no_groups_anywhere, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.facts
            .iter()
            .any(|f| f.key == "cw-server-log-groups-matched"),
        "expected account-level cw-server-log-groups-matched fact when no Region matches"
    );
    assert_eq!(
        replay_eval(&no_groups_anywhere, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // Case 3: Idle Region has ec2:DescribeInstances 403/429 error and no matching log groups while
    // the active Region is compliant -> InsufficientEvidence (never false Failed).
    for (error, expected_reason) in [
        (CallError::Denied, CoverageReason::MissingPermission),
        (CallError::Throttled, CoverageReason::RateLimit),
    ] {
        let mut ec2_gap = server_logs_healthy();
        ec2_gap
            .ec2_instances
            .insert((EU.to_owned(), None), Err(error));
        ec2_gap
            .log_groups
            .insert((EU.to_owned(), None), page(Vec::new()));
        assert_eq!(
            settled_with(&ec2_gap, RULE, &settings).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![expected_reason]
            )
        );
        let (eval, finished_at) = eval_rule(&ec2_gap, &settings, RULE).await;
        assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            replay_eval(&ec2_gap, RULE, eval, finished_at).unwrap(),
            Outcome::InsufficientEvidence
        );
    }
}

#[tokio::test]
async fn mismatched_metric_filter_and_alarm_dimensions_fail() {
    let settings = metric_alarm_settings(&[FILTER_NAME]);
    let build_fixture = |filter_dims: &[&str], alarm_dims: &[&str]| {
        let mut fake = server_logs_healthy();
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
                        dimension_names: filter_dims.iter().map(|s| (*s).to_owned()).collect(),
                    }],
                }]),
            );
            fake.cloudwatch_metric_alarms.insert(
                (region.clone(), None),
                page(vec![CloudWatchMetricAlarm {
                    alarm_name: ALARM_NAME.to_owned(),
                    actions_enabled: Some(true),
                    alarm_actions: vec![alarm_topic_arn(&region)],
                    metrics: vec![AlarmMetricRef {
                        metric_name: METRIC_NAME.to_owned(),
                        namespace: METRIC_NAMESPACE.to_owned(),
                        dimension_names: alarm_dims.iter().map(|s| (*s).to_owned()).collect(),
                    }],
                }]),
            );
        }
        fake
    };

    // Filter emits no dimensions, alarm monitors Role -> Failed.
    let alarm_extra_dim = build_fixture(&[], &["Role"]);
    let (eval, finished_at) = eval_rule(&alarm_extra_dim, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval(&alarm_extra_dim, RULE, eval, finished_at).unwrap(),
        Outcome::Failed
    );

    // Filter emits Env, alarm omits dimensions -> Failed.
    let alarm_missing_dim = build_fixture(&["Env"], &[]);
    assert_eq!(
        settled_with(&alarm_missing_dim, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Filter emits Env, alarm monitors Stage -> Failed.
    let alarm_wrong_dim = build_fixture(&["Env"], &["Stage"]);
    assert_eq!(
        settled_with(&alarm_wrong_dim, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Filter emits [Env, Role], alarm monitors only [Env] -> Failed.
    let alarm_subset_dim = build_fixture(&["Env", "Role"], &["Env"]);
    assert_eq!(
        settled_with(&alarm_subset_dim, RULE, &settings).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // Matching dimension sets [Env, Role] (order-independent) -> Passed + replay agrees.
    let matching_dims = build_fixture(&["Env", "Role"], &["Role", "Env"]);
    let (eval, finished_at) = eval_rule(&matching_dims, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(
        settled_with(&matching_dims, RULE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    assert_eq!(
        replay_eval(&matching_dims, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn judged_server_logs_inputs_reject_state_and_counter_tampering() {
    let region_list = regions();

    // 1. SERVER_LOG_GROUPS unset: non-zero failures or regionCount must be rejected by consistent().
    let unset_fake = server_logs_healthy();
    let unset_cfg = EssentialEightSettings::defaults();
    let (unset_eval, unset_finished) = eval_rule(&unset_fake, &unset_cfg, RULE).await;
    let unset_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        RULE,
        unset_eval,
        unset_fake.now_utc,
        unset_finished,
    );
    let unset_record = serde_json::to_value(&unset_check).unwrap();
    assert_eq!(
        replayed(unset_record.clone(), RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );
    for (field, value) in [("failures", 1), ("regionCount", 1), ("unproven", 1)] {
        let mut forged = unset_record.clone();
        forged["judged"][field] = serde_json::json!(value);
        assert!(
            replayed(forged, RULE.check_prefix).is_err(),
            "unset SERVER_LOG_GROUPS with {field}={value} must be rejected"
        );
    }

    // 2. State::None with 0 running EC2: failures=1 or failures exceeding readable Regions must be
    //    rejected by consistent().
    let mut no_ec2 = server_logs_healthy();
    for region in &region_list {
        no_ec2
            .ec2_instances
            .insert((region.clone(), None), page(Vec::new()));
    }
    let none_cfg = EssentialEightSettings::defaults().with_no_server_log_groups();
    let (none_eval, none_finished) = eval_rule(&no_ec2, &none_cfg, RULE).await;
    let none_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        RULE,
        none_eval,
        no_ec2.now_utc,
        none_finished,
    );
    let none_record = serde_json::to_value(&none_check).unwrap();
    assert_eq!(
        replayed(none_record.clone(), RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::NotApplicable
    );

    let mut none_spurious_failure = none_record.clone();
    none_spurious_failure["judged"]["failures"] = serde_json::json!(1);
    none_spurious_failure["outcome"] = serde_json::json!("failed");
    assert!(
        replayed(none_spurious_failure, RULE.check_prefix).is_err(),
        "State::None with 0 running EC2 and failures=1 must be rejected"
    );

    let mut none_excess_failures = none_record;
    none_excess_failures["judged"]["runningInternetFacingEc2"] = serde_json::json!(1);
    none_excess_failures["judged"]["failures"] = serde_json::json!(3);
    none_excess_failures["outcome"] = serde_json::json!("failed");
    assert!(
        replayed(none_excess_failures, RULE.check_prefix).is_err(),
        "State::None with failures > regionCount - regionsWithGaps must be rejected"
    );

    // 3. regionCount == 0 with non-zero failures or unproven must be rejected by consistent().
    let siem_fake = server_logs_healthy();
    let siem_cfg = siem_settings();
    let (siem_eval, siem_finished) = eval_rule(&siem_fake, &siem_cfg, RULE).await;
    let siem_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        RULE,
        siem_eval,
        siem_fake.now_utc,
        siem_finished,
    );
    let siem_record = serde_json::to_value(&siem_check).unwrap();

    let mut zero_regions_with_failure = siem_record.clone();
    zero_regions_with_failure["judged"]["regionCount"] = serde_json::json!(0);
    zero_regions_with_failure["judged"]["failures"] = serde_json::json!(1);
    zero_regions_with_failure["outcome"] = serde_json::json!("failed");
    assert!(
        replayed(zero_regions_with_failure, RULE.check_prefix).is_err(),
        "regionCount=0 with failures=1 must be rejected"
    );

    let mut zero_regions_with_unproven = siem_record;
    zero_regions_with_unproven["judged"]["regionCount"] = serde_json::json!(0);
    zero_regions_with_unproven["judged"]["unproven"] = serde_json::json!(1);
    zero_regions_with_unproven["outcome"] = serde_json::json!("insufficient_evidence");
    assert!(
        replayed(zero_regions_with_unproven, RULE.check_prefix).is_err(),
        "regionCount=0 with unproven=1 must be rejected"
    );
}

#[tokio::test]
async fn failing_server_logs_receipt_never_leaks_injected_secrets_or_tokens() {
    const SYNTHETIC_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const SYNTHETIC_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const SYNTHETIC_TOKEN: &str = "x-amz-security-token=FwoGZXIvYXdzEXAMPLE";
    const SYNTHETIC_SIGNATURE: &str = "Signature=0123456789abcdef0123456789abcdef";

    let mut fake = server_logs_healthy();
    // Inject synthetic secrets into untrusted failing metadata and unrelated resources in US,
    // plus an HTTP/SDK call failure in EU whose raw error body/headers never reach receipts.
    fake.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![ec2_instance(
            &format!("i-0{SYNTHETIC_KEY_ID}"),
            true,
            true,
            false,
        )]),
    );
    fake.ssm_associations.insert(
        (US.to_owned(), None),
        page(vec![
            SsmAssociation {
                id: "assoc-cw-healthy".to_owned(),
                name: "AmazonCloudWatch-ManageAgent".to_owned(),
                overview_status: Some("Success".to_owned()),
            },
            SsmAssociation {
                id: format!("assoc-{SYNTHETIC_SIGNATURE}"),
                name: format!("Custom-{SYNTHETIC_KEY_ID}"),
                overview_status: Some("Failed".to_owned()),
            },
        ]),
    );
    let mut failing_group = server_log_group(US, SERVER_LOG_GROUP, None);
    failing_group.arn = Some(format!(
        "arn:aws:logs:{US}:{ACCOUNT}:log-group:{SERVER_LOG_GROUP}:{SYNTHETIC_KEY_ID}"
    ));
    failing_group.kms_key_id = Some(format!("arn:aws:kms:{US}:{ACCOUNT}:key/{SYNTHETIC_SECRET}"));
    let unrelated_group =
        server_log_group(US, &format!("/aws/unrelated/{SYNTHETIC_TOKEN}"), Some(30));
    fake.log_groups.insert(
        (US.to_owned(), None),
        page(vec![failing_group, unrelated_group]),
    );
    fake.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        page(Vec::new()),
    );
    fake.log_metric_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        page(vec![LogMetricFilter {
            filter_name: FILTER_NAME.to_owned(),
            log_group_name: SERVER_LOG_GROUP.to_owned(),
            filter_pattern: Some(format!("{SYNTHETIC_KEY_ID} {SYNTHETIC_SECRET}")),
            metric_transformations: vec![MetricTransformation {
                metric_name: METRIC_NAME.to_owned(),
                metric_namespace: METRIC_NAMESPACE.to_owned(),
                dimension_names: vec![SYNTHETIC_SIGNATURE.to_owned()],
            }],
        }]),
    );
    fake.cloudwatch_metric_alarms.insert(
        (US.to_owned(), None),
        page(vec![
            CloudWatchMetricAlarm {
                alarm_name: ALARM_NAME.to_owned(),
                actions_enabled: Some(false),
                alarm_actions: vec![format!(
                    "arn:aws:sns:{US}:{ACCOUNT}:alerts?{SYNTHETIC_TOKEN}"
                )],
                metrics: vec![AlarmMetricRef {
                    metric_name: METRIC_NAME.to_owned(),
                    namespace: METRIC_NAMESPACE.to_owned(),
                    dimension_names: vec![SYNTHETIC_SIGNATURE.to_owned()],
                }],
            },
            CloudWatchMetricAlarm {
                alarm_name: format!("Unrelated-{SYNTHETIC_KEY_ID}"),
                actions_enabled: Some(true),
                alarm_actions: vec![SYNTHETIC_SECRET.to_owned()],
                metrics: vec![AlarmMetricRef {
                    metric_name: "CPUUtilization".to_owned(),
                    namespace: "AWS/EC2".to_owned(),
                    dimension_names: Vec::new(),
                }],
            },
        ]),
    );
    fake.log_groups
        .insert((EU.to_owned(), None), Err(CallError::Unavailable));

    let settings = metric_alarm_settings(&[FILTER_NAME]);
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Failed);
    let obs = details(&eval);
    assert!(
        obs.contains(SERVER_LOG_GROUP)
            && obs.contains("ActionsEnabled=false")
            && obs.contains("CloudWatch Logs DescribeLogGroups"),
        "failing and error observations must be present: {obs}"
    );

    let check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        RULE,
        eval,
        fake.now_utc,
        finished_at,
    );
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &check));

    let bundle = portable::export("northwind", &check).unwrap();
    let serialized = serde_json::to_string(&bundle).unwrap();
    for secret in [
        SYNTHETIC_KEY_ID,
        SYNTHETIC_SECRET,
        SYNTHETIC_TOKEN,
        SYNTHETIC_SIGNATURE,
        "AKIA",
        "x-amz-security-token",
        "Signature=",
        "FilterLogEvents",
    ] {
        assert!(
            !serialized.contains(secret),
            "exported failing receipt must not leak {secret}"
        );
    }
    assert!(
        fake.log_event_windows.lock().unwrap().is_empty(),
        "server log forwarding check must never invoke logs:FilterLogEvents"
    );
    assert_eq!(
        replayed(serde_json::to_value(&check).unwrap(), RULE.check_prefix)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
}

#[tokio::test]
async fn load_balancer_targets_classify_private_ec2_exposure_for_alb_nlb_classic_and_internal() {
    let settings = siem_settings();

    // 1. Internet-facing ALB (instance target): private-IP WIN_INSTANCE_ID becomes internet-facing.
    let mut alb_instance = server_logs_healthy();
    wire_elb_v2_targets(
        &mut alb_instance,
        US,
        elb_v2_lb(
            US,
            "public-alb",
            Some("internet-facing"),
            Some("application"),
        ),
        elb_v2_tg(US, "web-inst-tg", Some("instance")),
        &[WIN_INSTANCE_ID],
    );
    let (eval, finished_at) = eval_rule(&alb_instance, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    let text = details(&eval);
    assert!(
        text.contains("2 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"),
        "ALB instance target must promote private EC2 to ISM-1906: {text}"
    );
    assert_eq!(
        replay_eval(&alb_instance, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 2. Internet-facing ALB (IP target): private IP 10.0.1.20 on WIN_INSTANCE_ID matches.
    let mut alb_ip = server_logs_healthy();
    wire_elb_v2_targets(
        &mut alb_ip,
        US,
        elb_v2_lb(
            US,
            "public-ip-alb",
            Some("internet-facing"),
            Some("application"),
        ),
        elb_v2_tg(US, "web-ip-tg", Some("ip")),
        &["10.0.1.20"],
    );
    let (eval, finished_at) = eval_rule(&alb_ip, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains("2 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"),
        "ALB IP target must promote private EC2 to ISM-1906: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&alb_ip, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 3. Internet-facing NLB (direct instance target AND transitive TargetType=alb -> internal ALB).
    let mut nlb_direct = server_logs_healthy();
    wire_elb_v2_targets(
        &mut nlb_direct,
        US,
        elb_v2_lb(US, "edge-nlb", Some("internet-facing"), Some("network")),
        elb_v2_tg(US, "nlb-inst-tg", Some("instance")),
        &[WIN_INSTANCE_ID],
    );
    let (eval, finished_at) = eval_rule(&nlb_direct, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains("2 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"),
        "NLB instance target must promote private EC2 to ISM-1906: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&nlb_direct, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    let mut nlb_to_alb = server_logs_healthy();
    let edge_nlb = elb_v2_lb(US, "edge-nlb", Some("internet-facing"), Some("network"));
    let internal_alb = elb_v2_lb(US, "backend-alb", Some("internal"), Some("application"));
    let nlb_tg = elb_v2_tg(US, "nlb-alb-tg", Some("alb"));
    let alb_tg = elb_v2_tg(US, "alb-ip-tg", Some("ip"));
    nlb_to_alb.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![running_ec2_with_private_ips(
            WIN_INSTANCE_ID,
            &["10.9.0.5"],
            true,
        )]),
    );
    nlb_to_alb.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![edge_nlb.clone(), internal_alb.clone()]),
    );
    nlb_to_alb.elb_v2_target_groups.insert(
        (US.to_owned(), edge_nlb.arn, None),
        page(vec![nlb_tg.clone()]),
    );
    nlb_to_alb.elb_v2_target_health.insert(
        (US.to_owned(), nlb_tg.arn),
        Ok(vec![ElbTarget {
            id: internal_alb.arn.clone(),
        }]),
    );
    nlb_to_alb.elb_v2_target_groups.insert(
        (US.to_owned(), internal_alb.arn, None),
        page(vec![alb_tg.clone()]),
    );
    nlb_to_alb.elb_v2_target_health.insert(
        (US.to_owned(), alb_tg.arn),
        Ok(vec![ElbTarget {
            id: "10.9.0.5".to_owned(),
        }]),
    );
    let (eval, finished_at) = eval_rule(&nlb_to_alb, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains("1 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"),
        "NLB -> internal ALB transitive target must promote private EC2 to ISM-1906: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&nlb_to_alb, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 4. Internet-facing Classic Load Balancer target.
    let mut classic = server_logs_healthy();
    classic.classic_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![classic_lb(
            "legacy-public-elb",
            Some("internet-facing"),
            &[WIN_INSTANCE_ID],
        )]),
    );
    let (eval, finished_at) = eval_rule(&classic, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains("2 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)"),
        "Classic internet-facing LB target must promote private EC2 to ISM-1906: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&classic, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );

    // 5. Internal ALB, NLB, and Classic LB keep private EC2 classified as non-internet-facing.
    let mut internal_only = server_logs_healthy();
    internal_only.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![running_ec2_with_private_ips(
            WIN_INSTANCE_ID,
            &["10.0.1.20"],
            true,
        )]),
    );
    internal_only.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![
            elb_v2_lb(US, "int-alb", Some("internal"), Some("application")),
            elb_v2_lb(US, "int-nlb", Some("internal"), Some("network")),
        ]),
    );
    internal_only.classic_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![classic_lb(
            "int-classic",
            Some("internal"),
            &[WIN_INSTANCE_ID],
        )]),
    );
    let (eval, finished_at) = eval_rule(&internal_only, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(
        details(&eval).contains("0 internet-facing (ISM-1906), 1 non-internet-facing (ISM-1907)"),
        "internal load balancers must keep private EC2 non-internet-facing (ISM-1907): {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&internal_only, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn load_balancer_read_failures_yield_insufficient_evidence_never_pass_and_replay() {
    let settings = siem_settings();

    // 1. ELBv2 DescribeLoadBalancers denied -> InsufficientEvidence (never Passed).
    let mut v2_denied = server_logs_healthy();
    v2_denied
        .elb_v2_load_balancers
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&v2_denied, RULE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let (eval, finished_at) = eval_rule(&v2_denied, &settings, RULE).await;
    assert_eq!(
        replay_eval(&v2_denied, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // 2. ELBv2 DescribeTargetGroups denied on an internet-facing ALB -> InsufficientEvidence
    //    (and gap observation strips account ID from LB ARN).
    let mut tg_denied = server_logs_healthy();
    let pub_alb = elb_v2_lb(
        US,
        "public-alb",
        Some("internet-facing"),
        Some("application"),
    );
    tg_denied
        .elb_v2_load_balancers
        .insert((US.to_owned(), None), page(vec![pub_alb.clone()]));
    tg_denied
        .elb_v2_target_groups
        .insert((US.to_owned(), pub_alb.arn, None), Err(CallError::Denied));
    let (eval, finished_at) = eval_rule(&tg_denied, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    let text = details(&eval);
    assert!(
        text.contains("DescribeTargetGroups for app/public-alb/1234567890abcdef")
            && !text.contains(":loadbalancer/"),
        "ELB gap must name DescribeTargetGroups with short LB suffix and no raw ARN: {text}"
    );
    assert_eq!(
        replay_eval(&tg_denied, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // 3. ELBv2 DescribeTargetHealth throttled -> InsufficientEvidence (RateLimit).
    let mut health_throttled = server_logs_healthy();
    let pub_nlb = elb_v2_lb(US, "edge-nlb", Some("internet-facing"), Some("network"));
    let tg = elb_v2_tg(US, "edge-tg", Some("instance"));
    health_throttled
        .elb_v2_load_balancers
        .insert((US.to_owned(), None), page(vec![pub_nlb.clone()]));
    health_throttled
        .elb_v2_target_groups
        .insert((US.to_owned(), pub_nlb.arn, None), page(vec![tg.clone()]));
    health_throttled
        .elb_v2_target_health
        .insert((US.to_owned(), tg.arn), Err(CallError::Throttled));
    assert_eq!(
        settled_with(&health_throttled, RULE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    // 4. Classic DescribeLoadBalancers denied -> InsufficientEvidence.
    let mut classic_denied = server_logs_healthy();
    classic_denied
        .classic_load_balancers
        .insert((US.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        settled_with(&classic_denied, RULE, &settings).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // 5. Omitted or unrecognized Scheme fails closed as InsufficientEvidence (never Pass).
    let mut unknown_scheme = server_logs_healthy();
    unknown_scheme.elb_v2_load_balancers.insert(
        (US.to_owned(), None),
        page(vec![elb_v2_lb(
            US,
            "mystery-alb",
            None,
            Some("application"),
        )]),
    );
    let (eval, finished_at) = eval_rule(&unknown_scheme, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(&unknown_scheme, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // 6. Confirmed State::None with running EC2 and ELB read failure in ALL active Regions
    //    yields InsufficientEvidence and replays cleanly (satisfying consistent() invariants).
    let none_settings = EssentialEightSettings::defaults().with_no_server_log_groups();
    let mut state_none_elb_err = server_logs_healthy();
    for region in regions() {
        state_none_elb_err
            .elb_v2_load_balancers
            .insert((region, None), Err(CallError::Denied));
    }
    let (eval, finished_at) = eval_rule(&state_none_elb_err, &none_settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(&state_none_elb_err, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn composite_alarm_with_enabled_actions_satisfies_metric_filter_and_disabled_fails() {
    const COMPOSITE_NAME: &str = "ServerSecurityComposite";
    let by_filter = metric_alarm_settings(&[FILTER_NAME]);
    let by_metric_alarm = metric_alarm_settings(&[ALARM_NAME]);
    let by_composite = metric_alarm_settings(&[COMPOSITE_NAME]);

    // 1. Metric alarm with enabled actions itself still passes directly.
    let mut direct_metric = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut direct_metric, Some(true), true);
    assert_eq!(
        settled_with(&direct_metric, RULE, &by_filter).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // 2. Metric alarm with no AlarmActions feeding an enabled composite alarm with actions -> Pass
    //    (matched by filter name, metric alarm name, AND composite alarm name; supports suppressor
    //    AND NOT ALARM(...) and ARN child references).
    let mut composite_ok = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut composite_ok, Some(true), false);
    for region in regions() {
        let rule = format!(
            r#"ALARM("arn:aws:cloudwatch:{region}:{ACCOUNT}:alarm:{ALARM_NAME}") AND NOT ALARM("MaintenanceMode")"#
        );
        composite_ok.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![composite_alarm(
                COMPOSITE_NAME,
                Some(true),
                vec![alarm_topic_arn(&region)],
                Some(&rule),
            )]),
        );
    }
    for (label, settings) in [
        ("by filter", &by_filter),
        ("by metric alarm", &by_metric_alarm),
        ("by composite alarm", &by_composite),
    ] {
        let (eval, finished_at) = eval_rule(&composite_ok, settings, RULE).await;
        assert_eq!(eval.outcome, Outcome::Passed, "{label}");
        assert_eq!(eval.coverage.state(), CoverageState::Complete, "{label}");
        let text = details(&eval);
        assert!(
            text.contains(COMPOSITE_NAME)
                && text.contains(ALARM_NAME)
                && text.contains("ActionsEnabled=true")
                && text.contains(&alarm_topic_arn(US)),
            "{label}: expected composite alarm evidence, got: {text}"
        );
        assert_eq!(
            replay_eval(&composite_ok, RULE, eval, finished_at).unwrap(),
            Outcome::Passed,
            "{label}"
        );
    }

    // 3. Nested composite alarm (MetricAlarm -> MidComposite without actions -> TopComposite with
    //    enabled actions) also satisfies the required metric filter.
    let mut nested = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut nested, Some(false), false);
    for region in regions() {
        nested.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![
                composite_alarm(
                    "MidComposite",
                    Some(false),
                    Vec::new(),
                    Some(&format!("ALARM({ALARM_NAME})")),
                ),
                composite_alarm(
                    "TopComposite",
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(r#"ALARM("MidComposite")"#),
                ),
            ]),
        );
    }
    assert_eq!(
        settled_with(&nested, RULE, &by_filter).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // 4. Composite alarm with ActionsEnabled=false -> Failed (never Pass) and replays offline.
    let mut composite_disabled = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut composite_disabled, Some(true), false);
    for region in regions() {
        composite_disabled.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![composite_alarm(
                COMPOSITE_NAME,
                Some(false),
                vec![alarm_topic_arn(&region)],
                Some(&format!("ALARM({ALARM_NAME})")),
            )]),
        );
    }
    for (label, settings) in [("by filter", &by_filter), ("by composite", &by_composite)] {
        let (eval, finished_at) = eval_rule(&composite_disabled, settings, RULE).await;
        assert_eq!(eval.outcome, Outcome::Failed, "{label}");
        assert!(
            details(&eval).contains(COMPOSITE_NAME)
                && details(&eval).contains("ActionsEnabled=false"),
            "{label}: {}",
            details(&eval)
        );
        assert_eq!(
            replay_eval(&composite_disabled, RULE, eval, finished_at).unwrap(),
            Outcome::Failed,
            "{label}"
        );
    }

    // 5. Composite alarm with empty AlarmActions -> Failed.
    let mut composite_empty_actions = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut composite_empty_actions, Some(true), false);
    for region in regions() {
        composite_empty_actions.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![composite_alarm(
                COMPOSITE_NAME,
                Some(true),
                Vec::new(),
                Some(&format!("ALARM({ALARM_NAME})")),
            )]),
        );
    }
    assert_eq!(
        settled_with(&composite_empty_actions, RULE, &by_filter).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );

    // 6. Negated suppressor NOT ALARM(metric_alarm) or plain OK(metric_alarm) does NOT count as wired -> Failed.
    for (label, rule) in [
        (
            "negated suppressor",
            format!(r#"ALARM("Other") AND NOT ALARM("{ALARM_NAME}")"#),
        ),
        ("plain OK state", format!(r#"OK("{ALARM_NAME}")"#)),
        (
            "wrong region ARN",
            format!(r#"ALARM("arn:aws:cloudwatch:ap-southeast-2:{ACCOUNT}:alarm:{ALARM_NAME}")"#),
        ),
    ] {
        let mut not_wired = server_logs_healthy();
        wire_metric_filter_and_alarm(&mut not_wired, Some(true), false);
        for region in regions() {
            not_wired.cloudwatch_composite_alarms.insert(
                (region.clone(), None),
                page(vec![composite_alarm(
                    COMPOSITE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(&rule),
                )]),
            );
        }
        assert_eq!(
            settled_with(&not_wired, RULE, &by_filter).await,
            (Outcome::Failed, CoverageState::Complete, Vec::new()),
            "{label} must not count as wired"
        );
    }

    // 7. Composite alarm with omitted ActionsEnabled -> InsufficientEvidence (never Pass).
    let mut composite_omitted = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut composite_omitted, Some(true), false);
    for region in regions() {
        composite_omitted.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![composite_alarm(
                COMPOSITE_NAME,
                None,
                vec![alarm_topic_arn(&region)],
                Some(&format!("ALARM({ALARM_NAME})")),
            )]),
        );
    }
    assert_eq!(
        settled_with(&composite_omitted, RULE, &by_filter).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // 8. Multi-page CompositeAlarm pagination passes; DescribeAlarms(CompositeAlarm) error yields
    //    InsufficientEvidence (never Pass).
    let mut paged = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut paged, Some(true), false);
    for region in regions() {
        paged.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            Ok(Page {
                items: vec![composite_alarm(
                    "UnrelatedComposite",
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(r#"ALARM("OtherAlarm")"#),
                )],
                next: Some("comp-page-2".to_owned()),
            }),
        );
        paged.cloudwatch_composite_alarms.insert(
            (region.clone(), Some("comp-page-2".to_owned())),
            page(vec![composite_alarm(
                COMPOSITE_NAME,
                Some(true),
                vec![alarm_topic_arn(&region)],
                Some(&format!("ALARM({ALARM_NAME})")),
            )]),
        );
    }
    assert_eq!(
        settled_with(&paged, RULE, &by_filter).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let mut comp_denied = paged;
    comp_denied.cloudwatch_composite_alarms.insert(
        (US.to_owned(), Some("comp-page-2".to_owned())),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled_with(&comp_denied, RULE, &by_filter).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn composite_alarm_constant_false_or_true_absorption_does_not_wire_metric_filter() {
    const COMPOSITE_NAME: &str = "ConstantAbsorbedComposite";
    let by_filter = metric_alarm_settings(&[FILTER_NAME]);
    let by_metric_alarm = metric_alarm_settings(&[ALARM_NAME]);

    for (label, rule) in [
        ("AND FALSE", format!(r#"ALARM("{ALARM_NAME}") AND FALSE"#)),
        (
            "AND NOT TRUE",
            format!(r#"ALARM("{ALARM_NAME}") AND NOT TRUE"#),
        ),
        (
            "De Morgan FALSE",
            format!(r#"NOT (NOT ALARM("{ALARM_NAME}") OR TRUE)"#),
        ),
        ("OR TRUE", format!(r#"ALARM("{ALARM_NAME}") OR TRUE"#)),
        (
            "OR NOT FALSE",
            format!(r#"ALARM("{ALARM_NAME}") OR NOT FALSE"#),
        ),
        (
            "De Morgan TRUE",
            format!(r#"NOT (NOT ALARM("{ALARM_NAME}") AND FALSE)"#),
        ),
    ] {
        let mut fake = server_logs_healthy();
        wire_metric_filter_and_alarm(&mut fake, Some(true), false);
        for region in regions() {
            fake.cloudwatch_composite_alarms.insert(
                (region.clone(), None),
                page(vec![composite_alarm(
                    COMPOSITE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(&rule),
                )]),
            );
        }
        for (lookup, settings) in [("by filter", &by_filter), ("by alarm", &by_metric_alarm)] {
            let (eval, finished_at) = eval_rule(&fake, settings, RULE).await;
            assert_eq!(
                eval.outcome,
                Outcome::Failed,
                "{label} ({lookup}) must fail rather than pass"
            );
            assert_eq!(
                eval.coverage.state(),
                CoverageState::Complete,
                "{label} ({lookup})"
            );
            assert_eq!(
                replay_eval(&fake, RULE, eval, finished_at).unwrap(),
                Outcome::Failed,
                "{label} ({lookup})"
            );
        }
    }

    // Constant identity (AND TRUE, OR FALSE, or a live branch beside a FALSE branch) still wires.
    for (label, rule) in [
        ("AND TRUE", format!(r#"ALARM("{ALARM_NAME}") AND TRUE"#)),
        (
            "FALSE branch OR live branch",
            format!(r#"(ALARM("OtherAlarm") AND FALSE) OR ALARM("{ALARM_NAME}")"#),
        ),
    ] {
        let mut fake = server_logs_healthy();
        wire_metric_filter_and_alarm(&mut fake, Some(true), false);
        for region in regions() {
            fake.cloudwatch_composite_alarms.insert(
                (region.clone(), None),
                page(vec![composite_alarm(
                    COMPOSITE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(&rule),
                )]),
            );
        }
        assert_eq!(
            settled_with(&fake, RULE, &by_filter).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "{label} must still wire the metric filter"
        );
    }
}

#[tokio::test]
async fn unreadable_composite_alarm_rule_yields_insufficient_evidence_never_failed() {
    const OPAQUE_NAME: &str = "OpaqueServerComposite";
    const MID_OPAQUE: &str = "MidOpaqueComposite";
    const TOP_COMPOSITE: &str = "TopServerComposite";
    let by_filter = metric_alarm_settings(&[FILTER_NAME]);
    let by_metric_alarm = metric_alarm_settings(&[ALARM_NAME]);
    let by_top = metric_alarm_settings(&[TOP_COMPOSITE]);

    // 1. Step 5: enabled composite with actions and omitted, blank, or unparseable AlarmRule
    //    turns an otherwise unwired required filter or metric alarm into InsufficientEvidence
    //    (never Failed) and names the unreadable composite.
    for (label, rule) in [
        ("omitted rule", None),
        ("blank rule", Some("   ")),
        ("unparseable rule", Some("ALARM(")),
    ] {
        let mut fake = server_logs_healthy();
        wire_metric_filter_and_alarm(&mut fake, Some(true), false);
        for region in regions() {
            fake.cloudwatch_composite_alarms.insert(
                (region.clone(), None),
                page(vec![composite_alarm(
                    OPAQUE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    rule,
                )]),
            );
        }
        for (lookup, settings) in [("by filter", &by_filter), ("by alarm", &by_metric_alarm)] {
            let (eval, finished_at) = eval_rule(&fake, settings, RULE).await;
            assert_eq!(
                eval.outcome,
                Outcome::InsufficientEvidence,
                "{label} ({lookup}) must be InsufficientEvidence, never Failed"
            );
            assert_eq!(eval.coverage.state(), CoverageState::Complete);
            let text = details(&eval);
            assert!(
                text.contains(OPAQUE_NAME),
                "{label} ({lookup}) must name the unreadable composite {OPAQUE_NAME}: {text}"
            );
            assert_eq!(
                replay_eval(&fake, RULE, eval, finished_at).unwrap(),
                Outcome::InsufficientEvidence,
                "{label} ({lookup})"
            );
        }
    }

    // 2. Nested chain: TopComposite (enabled with actions, readable ALARM(MidOpaque)) depends on
    //    MidOpaque (no actions, omitted/unparseable AlarmRule). All three lookup modes (filter,
    //    metric alarm, and TopComposite) yield InsufficientEvidence naming MidOpaque.
    for (label, mid_rule) in [("omitted mid", None), ("unparseable mid", Some("ALARM("))] {
        let mut nested = server_logs_healthy();
        wire_metric_filter_and_alarm(&mut nested, Some(true), false);
        for region in regions() {
            nested.cloudwatch_composite_alarms.insert(
                (region.clone(), None),
                page(vec![
                    composite_alarm(MID_OPAQUE, Some(false), Vec::new(), mid_rule),
                    composite_alarm(
                        TOP_COMPOSITE,
                        Some(true),
                        vec![alarm_topic_arn(&region)],
                        Some(&format!(r#"ALARM("{MID_OPAQUE}")"#)),
                    ),
                ]),
            );
        }
        for (lookup, settings) in [
            ("by filter", &by_filter),
            ("by alarm", &by_metric_alarm),
            ("by top composite", &by_top),
        ] {
            let (eval, finished_at) = eval_rule(&nested, settings, RULE).await;
            assert_eq!(
                eval.outcome,
                Outcome::InsufficientEvidence,
                "{label} ({lookup}) must be InsufficientEvidence, never Failed"
            );
            let text = details(&eval);
            assert!(
                text.contains(MID_OPAQUE),
                "{label} ({lookup}) must name the unreadable nested composite {MID_OPAQUE}: {text}"
            );
            assert_eq!(
                replay_eval(&nested, RULE, eval, finished_at).unwrap(),
                Outcome::InsufficientEvidence,
                "{label} ({lookup})"
            );
        }
    }

    // 3. Step 5b: required composite matches a metric filter with disabled actions, while an
    //    enabled unreadable parent composite exists -> InsufficientEvidence naming it.
    let mut named_mid = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut named_mid, Some(true), false);
    for region in regions() {
        named_mid.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![
                composite_alarm(
                    "MidReadableComposite",
                    Some(false),
                    Vec::new(),
                    Some(&format!(r#"ALARM("{ALARM_NAME}")"#)),
                ),
                composite_alarm(
                    OPAQUE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    None,
                ),
            ]),
        );
    }
    let by_mid = metric_alarm_settings(&["MidReadableComposite"]);
    let (eval, finished_at) = eval_rule(&named_mid, &by_mid, RULE).await;
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        details(&eval).contains(OPAQUE_NAME),
        "expected {OPAQUE_NAME} in observation: {}",
        details(&eval)
    );
    assert_eq!(
        replay_eval(&named_mid, RULE, eval, finished_at).unwrap(),
        Outcome::InsufficientEvidence
    );

    // 4. A readable enabled path still passes even when an unrelated unreadable composite exists.
    let mut readable_wins = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut readable_wins, Some(true), false);
    for region in regions() {
        readable_wins.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![
                composite_alarm(
                    OPAQUE_NAME,
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    None,
                ),
                composite_alarm(
                    "WorkingComposite",
                    Some(true),
                    vec![alarm_topic_arn(&region)],
                    Some(&format!(r#"ALARM("{ALARM_NAME}")"#)),
                ),
            ]),
        );
    }
    assert_eq!(
        settled_with(&readable_wins, RULE, &by_filter).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // 5. A disabled unreadable composite that feeds no enabled composite cannot wire the alarm,
    //    so an unwired metric alarm still fails.
    let mut disabled_opaque = server_logs_healthy();
    wire_metric_filter_and_alarm(&mut disabled_opaque, Some(true), false);
    for region in regions() {
        disabled_opaque.cloudwatch_composite_alarms.insert(
            (region.clone(), None),
            page(vec![composite_alarm(
                OPAQUE_NAME,
                Some(false),
                Vec::new(),
                None,
            )]),
        );
    }
    assert_eq!(
        settled_with(&disabled_opaque, RULE, &by_filter).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
}

#[tokio::test]
async fn empty_target_group_keeps_read_complete_and_exposes_no_instance() {
    let settings = siem_settings();
    let mut fake = server_logs_healthy();
    fake.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![running_ec2_with_private_ips(
            WIN_INSTANCE_ID,
            &["10.0.1.20"],
            true,
        )]),
    );
    wire_elb_v2_targets(
        &mut fake,
        US,
        elb_v2_lb(
            US,
            "public-empty-alb",
            Some("internet-facing"),
            Some("application"),
        ),
        elb_v2_tg(US, "empty-tg", Some("instance")),
        &[],
    );

    assert_eq!(
        settled_with(&fake, RULE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    let (eval, finished_at) = eval_rule(&fake, &settings, RULE).await;
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.coverage.state(), CoverageState::Complete);
    let text = details(&eval);
    assert!(
        text.contains("0 internet-facing (ISM-1906), 1 non-internet-facing (ISM-1907)"),
        "empty target group must expose no instance and keep read complete: {text}"
    );
    assert_eq!(
        replay_eval(&fake, RULE, eval, finished_at).unwrap(),
        Outcome::Passed
    );
}
