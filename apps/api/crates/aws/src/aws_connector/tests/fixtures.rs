//! Shared fixture builders and portable-receipt verification helpers for the AWS check test
//! modules (`account_security_contact`, `cloudtrail_log_protection`,
//! `cloudwatch_log_group_protection`, `cloudwatch_server_logs`, `guardduty_runtime`,
//! `inspector_hybrid`, `security_findings_triage`).

use chrono::{DateTime, TimeZone, Utc};
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest, Sha256};

use super::{
    ACCOUNT, AlarmMetricRef, Authorization, ClassicLoadBalancer, CloudWatchCompositeAlarm,
    CloudWatchMetricAlarm, Ec2Instance, ElbTarget, ElbV2LoadBalancer, ElbV2TargetGroup, Fake,
    GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
    GuardDutyDetectorFeature, GuardDutyFinding, InspectorCoveredResource, LogGroup,
    LogMetricFilter, LogSubscriptionFilter, MetricTransformation, Outcome, RuleIdentity,
    SecurityAlternateContact, SecurityHubThreatFinding, collect, inline, page, principal, regions,
    rules,
};
use crate::connector_contract::{CheckResult, portable};

pub(super) const TENANT: &str = "northwind";
pub(super) const LINUX_INSTANCE_ID: &str = "i-0lnx123456789abcd";
pub(super) const WIN_INSTANCE_ID: &str = "i-0win123456789abcd";

pub(super) fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

pub(super) fn admin_arn() -> String {
    format!("arn:aws:iam::{ACCOUNT}:user/priya")
}

pub(super) fn recorded_check(
    fake: &Fake,
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    collect::recorded(
        TENANT,
        ACCOUNT,
        &regions(),
        rule,
        eval,
        fake.now_utc,
        finished_at,
    )
}

pub(super) fn replay_eval_ok(
    fake: &Fake,
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> Outcome {
    super::replay_eval(fake, rule, eval, finished_at).expect("portable receipt must verify offline")
}

pub(super) fn verify_portable_bundle(check: &CheckResult) -> portable::Verification {
    assert!(
        portable::fits(TENANT, check),
        "exported receipt must fit portable::MAX_BYTES"
    );
    let bundle = portable::export(TENANT, check).expect("bundle exports");
    let bytes = serde_json::to_vec(&bundle).expect("bundle serializes");
    assert!(
        bytes.len() <= portable::MAX_BYTES,
        "serialized bundle {} bytes exceeded portable::MAX_BYTES ({})",
        bytes.len(),
        portable::MAX_BYTES
    );
    let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
    let verified = portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES)
        .expect("exported bundle must verify offline");
    assert_eq!(verified.outcome, check.outcome());
    verified
}

pub(super) fn all_replayable_aws_rules() -> Vec<RuleIdentity> {
    rules::ALL
        .into_iter()
        .chain(rules::ESSENTIAL_EIGHT_V1)
        .collect()
}

pub(super) fn export_and_verify_judged_all_versions(
    check: &CheckResult,
) -> std::io::Result<portable::Verification> {
    let bundle = portable::export(TENANT, check).expect("bundle exports");
    let bytes = serde_json::to_vec(&bundle).expect("bundle serializes");
    let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
    portable::verify_judged(
        &bytes[..],
        &digest,
        all_replayable_aws_rules(),
        &rules::JUDGES,
    )
}

pub(super) fn ec2_instance(
    id: &str,
    running: bool,
    public_ip: bool,
    is_windows: bool,
) -> Ec2Instance {
    Ec2Instance {
        id: id.to_owned(),
        running,
        public_ip,
        private_ips: Vec::new(),
        is_windows,
    }
}

pub(super) fn running_ec2_with_private_ips(
    id: &str,
    private_ips: &[&str],
    is_windows: bool,
) -> Ec2Instance {
    Ec2Instance {
        id: id.to_owned(),
        running: true,
        public_ip: false,
        private_ips: private_ips.iter().map(|ip| (*ip).to_owned()).collect(),
        is_windows,
    }
}

pub(super) fn elb_v2_lb(
    region: &str,
    name: &str,
    scheme: Option<&str>,
    lb_type: Option<&str>,
) -> ElbV2LoadBalancer {
    let kind_seg = match lb_type {
        Some("network") => "net",
        Some("gateway") => "gwy",
        _ => "app",
    };
    ElbV2LoadBalancer {
        arn: format!(
            "arn:aws:elasticloadbalancing:{region}:{ACCOUNT}:loadbalancer/{kind_seg}/{name}/1234567890abcdef"
        ),
        name: name.to_owned(),
        scheme: scheme.map(str::to_owned),
        lb_type: lb_type.map(str::to_owned),
    }
}

pub(super) fn elb_v2_tg(region: &str, name: &str, target_type: Option<&str>) -> ElbV2TargetGroup {
    ElbV2TargetGroup {
        arn: format!(
            "arn:aws:elasticloadbalancing:{region}:{ACCOUNT}:targetgroup/{name}/fedcba0987654321"
        ),
        target_type: target_type.map(str::to_owned),
    }
}

pub(super) fn wire_elb_v2_targets(
    fake: &mut Fake,
    region: &str,
    lb: ElbV2LoadBalancer,
    tg: ElbV2TargetGroup,
    target_ids: &[&str],
) {
    let lb_arn = lb.arn.clone();
    let tg_arn = tg.arn.clone();
    fake.elb_v2_load_balancers
        .insert((region.to_owned(), None), page(vec![lb]));
    fake.elb_v2_target_groups
        .insert((region.to_owned(), lb_arn, None), page(vec![tg]));
    fake.elb_v2_target_health.insert(
        (region.to_owned(), tg_arn),
        Ok(target_ids
            .iter()
            .map(|id| ElbTarget {
                id: (*id).to_owned(),
            })
            .collect()),
    );
}

pub(super) fn classic_lb(
    name: &str,
    scheme: Option<&str>,
    instance_ids: &[&str],
) -> ClassicLoadBalancer {
    ClassicLoadBalancer {
        name: name.to_owned(),
        scheme: scheme.map(str::to_owned),
        instance_ids: instance_ids.iter().map(|id| (*id).to_owned()).collect(),
    }
}

pub(super) fn protected_log_group(
    region: &str,
    name: &str,
    retention_days: Option<i32>,
    kms_key_id: Option<String>,
) -> LogGroup {
    LogGroup {
        name: name.to_owned(),
        retention_days,
        arn: Some(format!(
            "arn:aws:logs:{region}:{ACCOUNT}:log-group:{name}:*"
        )),
        deletion_protection_enabled: Some(true),
        kms_key_id,
    }
}

pub(super) fn log_metric_filter(
    filter_name: &str,
    log_group_name: &str,
    filter_pattern: Option<&str>,
    metric_name: &str,
    metric_namespace: &str,
    dimension_names: &[&str],
) -> LogMetricFilter {
    LogMetricFilter {
        filter_name: filter_name.to_owned(),
        log_group_name: log_group_name.to_owned(),
        filter_pattern: filter_pattern.map(str::to_owned),
        metric_transformations: vec![MetricTransformation {
            metric_name: metric_name.to_owned(),
            metric_namespace: metric_namespace.to_owned(),
            dimension_names: dimension_names.iter().map(|d| (*d).to_owned()).collect(),
        }],
    }
}

pub(super) fn metric_alarm(
    alarm_name: &str,
    actions_enabled: Option<bool>,
    alarm_actions: Vec<String>,
    metric_name: &str,
    namespace: &str,
    dimension_names: &[&str],
) -> CloudWatchMetricAlarm {
    CloudWatchMetricAlarm {
        alarm_name: alarm_name.to_owned(),
        actions_enabled,
        alarm_actions,
        metrics: vec![AlarmMetricRef {
            metric_name: metric_name.to_owned(),
            namespace: namespace.to_owned(),
            dimension_names: dimension_names.iter().map(|d| (*d).to_owned()).collect(),
        }],
    }
}

pub(super) fn composite_alarm(
    alarm_name: &str,
    actions_enabled: Option<bool>,
    alarm_actions: Vec<String>,
    alarm_rule: Option<&str>,
) -> CloudWatchCompositeAlarm {
    CloudWatchCompositeAlarm {
        alarm_name: alarm_name.to_owned(),
        actions_enabled,
        alarm_actions,
        alarm_rule: alarm_rule.map(str::to_owned),
    }
}

pub(super) fn subscription_filter(
    filter_name: &str,
    log_group_name: &str,
    destination_arn: String,
) -> LogSubscriptionFilter {
    LogSubscriptionFilter {
        filter_name: filter_name.to_owned(),
        log_group_name: log_group_name.to_owned(),
        destination_arn,
    }
}

pub(super) fn push_iam_role_inline(
    fake: &mut Fake,
    role_name: &str,
    policy_name: &str,
    document: &str,
) {
    if let Some(Ok(auth_page)) = fake.authorization.get_mut(&None) {
        auth_page.items.push(Authorization::Role(principal(
            role_name,
            &[],
            vec![inline(policy_name, document)],
        )));
    }
}

pub(super) fn populated_security_contact(email: &str) -> SecurityAlternateContact {
    SecurityAlternateContact {
        contact_type: Some("SECURITY".to_owned()),
        email_address: Some(email.to_owned()),
        title: Some("Chief Information Security Officer".to_owned()),
        name_present: true,
        phone_number_present: true,
    }
}

pub(super) fn guardduty_detector_with_configs(
    id: &str,
    flow: &str,
    dns: &str,
    runtime: &str,
    additional: &[(&str, &str)],
) -> GuardDutyDetector {
    let additional_configuration = additional
        .iter()
        .map(|(name, status)| GuardDutyAdditionalConfig {
            name: (*name).to_owned(),
            status: Some((*status).to_owned()),
        })
        .collect();
    GuardDutyDetector {
        id: id.to_owned(),
        status: Some("ENABLED".to_owned()),
        features: vec![
            GuardDutyDetectorFeature {
                name: "FLOW_LOGS".to_owned(),
                status: Some(flow.to_owned()),
                additional_configuration: Vec::new(),
            },
            GuardDutyDetectorFeature {
                name: "DNS_LOGS".to_owned(),
                status: Some(dns.to_owned()),
                additional_configuration: Vec::new(),
            },
            GuardDutyDetectorFeature {
                name: "RUNTIME_MONITORING".to_owned(),
                status: Some(runtime.to_owned()),
                additional_configuration,
            },
        ],
    }
}

pub(super) fn guardduty_detector_with_features(
    id: &str,
    flow: &str,
    dns: &str,
    runtime: &str,
    ec2_agent_mgmt: Option<&str>,
) -> GuardDutyDetector {
    match ec2_agent_mgmt {
        Some(status) => guardduty_detector_with_configs(
            id,
            flow,
            dns,
            runtime,
            &[("EC2_AGENT_MANAGEMENT", status)],
        ),
        None => guardduty_detector_with_configs(id, flow, dns, runtime, &[]),
    }
}

pub(super) fn gd_ec2_coverage(
    resource_id: &str,
    status: &str,
    agent_version: Option<&str>,
    issue: Option<&str>,
    updated_at: Option<DateTime<Utc>>,
) -> GuardDutyCoverageResource {
    GuardDutyCoverageResource {
        resource_id: resource_id.to_owned(),
        resource_type: Some("EC2".to_owned()),
        ecs_is_fargate: false,
        coverage_status: Some(status.to_owned()),
        agent_version: agent_version.map(str::to_owned),
        issue: issue.map(str::to_owned),
        updated_at,
    }
}

pub(super) fn gd_cluster_coverage(
    resource_id: &str,
    resource_type: &str,
    ecs_is_fargate: bool,
    status: &str,
    agent_version: Option<&str>,
    issue: Option<&str>,
    updated_at: Option<DateTime<Utc>>,
) -> GuardDutyCoverageResource {
    GuardDutyCoverageResource {
        resource_id: resource_id.to_owned(),
        resource_type: Some(resource_type.to_owned()),
        ecs_is_fargate,
        coverage_status: Some(status.to_owned()),
        agent_version: agent_version.map(str::to_owned),
        issue: issue.map(str::to_owned),
        updated_at,
    }
}

pub(super) fn inspector_ec2_coverage(
    resource_id: &str,
    status_code: &str,
    status_reason: Option<&str>,
    last_scanned_at: Option<DateTime<Utc>>,
) -> InspectorCoveredResource {
    InspectorCoveredResource {
        resource_id: resource_id.to_owned(),
        resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
        scan_type: Some("PACKAGE".to_owned()),
        status_code: Some(status_code.to_owned()),
        status_reason: status_reason.map(str::to_owned),
        last_scanned_at,
    }
}

pub(super) fn gd_finding(
    id: &str,
    severity: Option<f64>,
    archived: Option<bool>,
    created_at: Option<DateTime<Utc>>,
) -> GuardDutyFinding {
    GuardDutyFinding {
        id: id.to_owned(),
        finding_type: Some("UnauthorizedAccess:EC2/SSHBruteForce".to_owned()),
        title: Some("SSH brute force".to_owned()),
        severity,
        archived,
        resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
        created_at,
        updated_at: created_at,
        created_at_unparseable: false,
    }
}

pub(super) fn sh_finding(
    id: &str,
    product: Option<&str>,
    severity: Option<&str>,
    record_state: Option<&str>,
    workflow_status: Option<&str>,
    has_compliance_control: bool,
    created_at: Option<DateTime<Utc>>,
) -> SecurityHubThreatFinding {
    SecurityHubThreatFinding {
        id: id.to_owned(),
        product_name: product.map(str::to_owned),
        title: Some("Suspicious command and control traffic".to_owned()),
        finding_type: Some("TTPs/Command and Control".to_owned()),
        severity_label: severity.map(str::to_owned),
        record_state: record_state.map(str::to_owned),
        workflow_status: workflow_status.map(str::to_owned),
        has_compliance_control,
        resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
        created_at,
        updated_at: created_at,
        created_at_unparseable: false,
    }
}
