//! Contract, fixture, pagination, error-classification, parameter-validation, and offline replay
//! tests for `aws-cloudwatch-server-log-forwarding-and-alerts` (`ISM-1906`, `ISM-1907`).

use super::{
    ACCOUNT, AlarmMetricRef, CallError, CloudWatchMetricAlarm, CoverageReason, CoverageState, EU,
    EssentialEightSettings, Fake, LogGroup, LogMetricFilter, LogSubscriptionFilter,
    MetricTransformation, Outcome, Page, RuleIdentity, SERVER_LOG_GROUP, SsmAssociation, US,
    collect, details, eval_rule,
    fixtures::{
        ec2_instance, elb_v2_lb, elb_v2_tg, log_metric_filter, metric_alarm, protected_log_group,
    },
    healthy, page, regions, replay_eval, replayed, rules, settled_with,
};
use crate::connector_contract::portable;

const RULE: RuleIdentity = rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS;
const FILTER_NAME: &str = "UnauthorizedServerEvents";
const ALARM_NAME: &str = "ServerSecurityEventAlert";
const METRIC_NAME: &str = "UnauthorizedServerEventCount";
const METRIC_NAMESPACE: &str = "Security/ServerLogs";
const FILTER_PATTERN: &str = "{ $.eventType = \"SecurityAlert\" }";

fn siem_arn(region: &str) -> String {
    format!("arn:aws:firehose:{region}:{ACCOUNT}:deliverystream/central-siem")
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
