//! AWS CloudWatch server log forwarding and security alert wiring evaluation
//! (`aws-cloudwatch-server-log-forwarding-and-alerts`).
//!
//! Provides partial automated evidence for `ISM-1906` (internet-facing servers) and `ISM-1907`
//! (non-internet-facing servers) using read-only metadata APIs already in AWS `SecurityAudit`
//! without reading raw log event payloads (`logs:FilterLogEvents` is never called).

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::Instant;

use super::{
    ELB_V2_LOAD_BALANCERS_CALL, Evaluation, Gap, RegionVerdict, RegionalElbExposure,
    RegionalLogGroups, RegionalSsmAssociationsCache, all_pages, by, cached_ssm_associations,
    count_running_ec2_by_exposure, essential_eight::RegionalEc2, fact, regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::normalize_token,
        essential_eight_settings::{
            CloudWatchServerLogsInputs, REQUIRED_METRIC_FILTER_ALARMS, SERVER_LOG_GROUPS,
            SIEM_DESTINATION_ARNS, VERIFY_SSM_MANAGE_AGENT, cw_server_logs_outcome,
            to_judged_value,
        },
        source::{
            CallError, CloudWatchMetricAlarm, Ec2Instance, LogGroup, LogMetricFilter, Source,
        },
    },
    connector_contract::Outcome,
    test_settings::{self, Settings, State},
};

const EC2_INSTANCES_CALL: &str = "EC2 DescribeInstances";
const SSM_ASSOCIATIONS_CALL: &str = "SSM ListAssociations";
const LOG_GROUPS_CALL: &str = "CloudWatch Logs DescribeLogGroups";
const SUBSCRIPTION_FILTERS_CALL: &str = "CloudWatch Logs DescribeSubscriptionFilters";
const METRIC_FILTERS_CALL: &str = "CloudWatch Logs DescribeMetricFilters";
const DESCRIBE_ALARMS_CALL: &str = "CloudWatch DescribeAlarms";
const MANAGE_AGENT_DOC: &str = "amazoncloudwatch-manageagent";

const RULE_LABEL: &str = "CloudWatch server log forwarding and alerts";
const RULE_SOURCE: &str = "EC2 DescribeInstances, Elastic Load Balancing DescribeLoadBalancers, DescribeTargetGroups, DescribeTargetHealth, Systems Manager ListAssociations, CloudWatch Logs DescribeLogGroups, DescribeSubscriptionFilters, DescribeMetricFilters and CloudWatch DescribeAlarms";
const EXPOSURE_ONLY_SOURCE: &str = "EC2 DescribeInstances and Elastic Load Balancing DescribeLoadBalancers, DescribeTargetGroups, DescribeTargetHealth";

#[derive(Default)]
struct RegionAccumulator {
    failures: Vec<String>,
    unproven: Vec<String>,
    gaps: Vec<Gap>,
    info: Vec<String>,
    read_any: bool,
}

#[derive(Default)]
struct RegionAlarmsCache {
    fetched: Option<Result<Vec<CloudWatchMetricAlarm>, CallError>>,
    gap_recorded: bool,
}

#[derive(Clone, Copy)]
struct RegionRoutingContext<'a> {
    region: &'a str,
    siem_patterns: &'a [String],
    required_alarms: &'a [String],
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlarmActionState {
    Enabled,
    Disabled,
    EmptyActions,
    ActionsEnabledOmitted,
}

#[derive(Default)]
struct RegionLogGroupsOutcome {
    log_groups_read: bool,
    matched: usize,
}

fn destination_matches_siem_pattern(destination_arn: &str, pattern: &str) -> bool {
    let dest = destination_arn.trim();
    let pat = pattern.trim();
    if dest.is_empty() || pat.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        !prefix.is_empty() && dest.starts_with(prefix)
    } else {
        dest == pat
    }
}

fn dimension_names_match(a: &[String], b: &[String]) -> bool {
    if a.is_empty() && b.is_empty() {
        return true;
    }
    if a.iter().any(|d| d.trim().is_empty()) || b.iter().any(|d| d.trim().is_empty()) {
        return false;
    }
    let a_set: BTreeSet<&str> = a.iter().map(String::as_str).map(str::trim).collect();
    let b_set: BTreeSet<&str> = b.iter().map(String::as_str).map(str::trim).collect();
    a_set == b_set
}

fn alarm_links_to_filter(alarm: &CloudWatchMetricAlarm, filter: &LogMetricFilter) -> bool {
    filter.metric_transformations.iter().any(|t| {
        let t_name = t.metric_name.trim();
        let t_ns = t.metric_namespace.trim();
        !t_name.is_empty()
            && !t_ns.is_empty()
            && alarm.metrics.iter().any(|m| {
                m.metric_name.trim() == t_name
                    && m.namespace.trim() == t_ns
                    && dimension_names_match(&m.dimension_names, &t.dimension_names)
            })
    })
}

fn alarm_action_state(alarm: &CloudWatchMetricAlarm) -> AlarmActionState {
    if alarm.actions_enabled == Some(false) {
        return AlarmActionState::Disabled;
    }
    let has_action = alarm.alarm_actions.iter().any(|a| !a.trim().is_empty());
    if !has_action {
        return AlarmActionState::EmptyActions;
    }
    match alarm.actions_enabled {
        Some(true) => AlarmActionState::Enabled,
        None => AlarmActionState::ActionsEnabledOmitted,
        Some(false) => AlarmActionState::Disabled,
    }
}

fn ordered_regions<'a>(
    ec2_by_region: &'a RegionalEc2,
    log_groups_by_region: Option<&'a RegionalLogGroups>,
) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    let lg_slice = log_groups_by_region.map(Vec::as_slice).unwrap_or(&[]);
    let mut regions = Vec::with_capacity(lg_slice.len().max(ec2_by_region.len()));
    for (region, _) in lg_slice {
        if seen.insert(region.as_str()) {
            regions.push(region.as_str());
        }
    }
    for (region, _) in ec2_by_region {
        if seen.insert(region.as_str()) {
            regions.push(region.as_str());
        }
    }
    regions
}

fn evaluate_unset_server_log_groups(
    settings: &Settings,
    inputs: CloudWatchServerLogsInputs,
) -> Evaluation {
    let mut facts = vec![fact(
        "cw-server-log-groups",
        "Server log groups",
        test_settings::missing_setting_detail(&SERVER_LOG_GROUPS),
        "Test settings",
    )];
    let mut blocking = vec![SERVER_LOG_GROUPS.key];
    if inputs.queried_siem_destinations.is_empty() && inputs.queried_required_alarms.is_empty() {
        if matches!(
            settings.get(SIEM_DESTINATION_ARNS.key).map(|s| &s.state),
            None | Some(State::Unset)
        ) {
            facts.push(fact(
                "cw-siem-destination-arns",
                "SIEM subscription destination ARNs",
                test_settings::missing_setting_detail(&SIEM_DESTINATION_ARNS),
                "Test settings",
            ));
            blocking.push(SIEM_DESTINATION_ARNS.key);
        }
        if matches!(
            settings
                .get(REQUIRED_METRIC_FILTER_ALARMS.key)
                .map(|s| &s.state),
            None | Some(State::Unset)
        ) {
            facts.push(fact(
                "cw-required-metric-filter-alarms",
                "Required metric filter or alarm names",
                test_settings::missing_setting_detail(&REQUIRED_METRIC_FILTER_ALARMS),
                "Test settings",
            ));
            blocking.push(REQUIRED_METRIC_FILTER_ALARMS.key);
        }
    }
    let outcome = cw_server_logs_outcome(&inputs, settings);
    Evaluation::account(outcome, facts)
        .setting_not_set(false, blocking)
        .with_judging(settings.clone(), to_judged_value(inputs))
}

fn evaluate_confirmed_no_server_log_groups(
    ec2_by_region: &RegionalEc2,
    elb_exposure: &RegionalElbExposure,
    settings: &Settings,
    mut inputs: CloudWatchServerLogsInputs,
) -> Evaluation {
    inputs.region_count = ec2_by_region.len();
    let mut verdicts = Vec::with_capacity(ec2_by_region.len());
    for (region, ec2_res) in ec2_by_region {
        match ec2_res {
            Err(error) => {
                inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, EC2_INSTANCES_CALL.to_owned()),
                ));
            }
            Ok(instances) => {
                let running_total = instances.iter().filter(|i| i.running).count();
                if running_total == 0 {
                    verdicts.push((
                        region.clone(),
                        RegionVerdict::Pass(
                            "0 running internet-facing EC2 servers (ISM-1906) and 0 running non-internet-facing EC2 servers (ISM-1907); server log groups confirmed none."
                                .to_owned(),
                        ),
                    ));
                    continue;
                }

                let mut acc = RegionAccumulator {
                    read_any: true,
                    ..RegionAccumulator::default()
                };
                match elb_exposure.get(region.as_str()) {
                    Some(exp) if exp.is_complete() => {
                        let (internet_facing, non_internet_facing) =
                            count_running_ec2_by_exposure(instances, &exp.targets);
                        inputs.running_internet_facing_ec2 = inputs
                            .running_internet_facing_ec2
                            .saturating_add(internet_facing);
                        inputs.running_non_internet_facing_ec2 = inputs
                            .running_non_internet_facing_ec2
                            .saturating_add(non_internet_facing);
                        acc.info.push(format!(
                            "Running EC2 servers: {internet_facing} internet-facing (ISM-1906), {non_internet_facing} non-internet-facing (ISM-1907)."
                        ));
                        acc.failures.push(format!(
                            "Server log groups were confirmed none, but {internet_facing} internet-facing (ISM-1906) and {non_internet_facing} non-internet-facing (ISM-1907) running EC2 servers exist in this Region."
                        ));
                        inputs.failures = inputs.failures.saturating_add(acc.failures.len());
                    }
                    Some(exp) => {
                        acc.read_any |= exp.read_any;
                        acc.gaps.extend(exp.gaps.iter().cloned());
                        acc.unproven.extend(exp.unproven.iter().cloned());
                        acc.info.push(format!(
                            "Running EC2 servers ({running_total}) exist in this Region, but load-balancer exposure could not be completely classified."
                        ));
                        inputs.unproven = inputs.unproven.saturating_add(acc.unproven.len());
                        if !acc.gaps.is_empty() {
                            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
                        }
                    }
                    None => {
                        acc.gaps
                            .push(Gap::call(ELB_V2_LOAD_BALANCERS_CALL, CallError::Unavailable));
                        acc.info.push(format!(
                            "Running EC2 servers ({running_total}) exist in this Region, but load-balancer exposure was not read."
                        ));
                        inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
                    }
                }
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Detailed {
                        failures: acc.failures,
                        unproven: acc.unproven,
                        read: acc.read_any,
                        gaps: acc.gaps,
                        info: acc.info,
                    },
                ));
            }
        }
    }

    let mut eval = regional(RULE_LABEL, EXPOSURE_ONLY_SOURCE, verdicts);
    if inputs.region_count == 0 {
        eval.facts.push(fact(
            "cw-server-log-regions",
            "Selected AWS Regions",
            "No AWS Regions were selected for CloudWatch server log forwarding evaluation.",
            "AWS collector",
        ));
    }
    eval.outcome = cw_server_logs_outcome(&inputs, settings);
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

async fn verify_ssm_manage_agent<S: Source>(
    source: &S,
    ssm_associations: &mut RegionalSsmAssociationsCache,
    region: &str,
    deadline: Instant,
    acc: &mut RegionAccumulator,
) {
    match cached_ssm_associations(source, ssm_associations, region, deadline).await {
        Ok(assocs) => {
            acc.read_any = true;
            let cw_assocs: Vec<_> = assocs
                .iter()
                .filter(|a| normalize_token(&a.name) == MANAGE_AGENT_DOC)
                .collect();
            if cw_assocs.is_empty() {
                acc.failures.push(
                    "No AmazonCloudWatch-ManageAgent SSM State Manager association exists in this Region with running EC2 servers."
                        .to_owned(),
                );
                return;
            }
            let mut healthy_ids = Vec::new();
            for assoc in cw_assocs {
                match assoc
                    .overview_status
                    .as_deref()
                    .map(normalize_token)
                    .as_deref()
                {
                    Some("success") => healthy_ids.push(assoc.id.as_str()),
                    Some("failed") => acc.failures.push(format!(
                        "AmazonCloudWatch-ManageAgent SSM association ({}) reports overview status Failed.",
                        assoc.id
                    )),
                    Some(other) => acc.unproven.push(format!(
                        "AmazonCloudWatch-ManageAgent SSM association ({}) reports overview status {other}.",
                        assoc.id
                    )),
                    None => acc.unproven.push(format!(
                        "AmazonCloudWatch-ManageAgent SSM association ({}) omitted overview status.",
                        assoc.id
                    )),
                }
            }
            if !healthy_ids.is_empty() {
                acc.info.push(format!(
                    "SSM AmazonCloudWatch-ManageAgent association status Success ({}).",
                    healthy_ids.join(", ")
                ));
            }
        }
        Err(error) => acc.gaps.push(Gap::call(SSM_ASSOCIATIONS_CALL, *error)),
    }
}

fn evaluate_metric_filter_alarms(
    group_name: &str,
    required_names: &[String],
    metric_filters: &[LogMetricFilter],
    alarms: &[CloudWatchMetricAlarm],
    acc: &mut RegionAccumulator,
) {
    for required in required_names {
        let req = required.trim();
        let matching_filters: Vec<&LogMetricFilter> = metric_filters
            .iter()
            .filter(|f| f.filter_name.trim() == req)
            .collect();
        let matching_alarms: Vec<&CloudWatchMetricAlarm> = alarms
            .iter()
            .filter(|a| a.alarm_name.trim() == req)
            .collect();

        let mut seen_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut candidate_pairs: Vec<(&LogMetricFilter, &CloudWatchMetricAlarm)> = Vec::new();

        for filter in &matching_filters {
            for alarm in alarms {
                if alarm_links_to_filter(alarm, filter)
                    && seen_pairs.insert((filter.filter_name.as_str(), alarm.alarm_name.as_str()))
                {
                    candidate_pairs.push((filter, alarm));
                }
            }
        }
        for alarm in &matching_alarms {
            for filter in metric_filters {
                if alarm_links_to_filter(alarm, filter)
                    && seen_pairs.insert((filter.filter_name.as_str(), alarm.alarm_name.as_str()))
                {
                    candidate_pairs.push((filter, alarm));
                }
            }
        }

        if let Some((filter, alarm)) = candidate_pairs
            .iter()
            .copied()
            .find(|(_, alarm)| alarm_action_state(alarm) == AlarmActionState::Enabled)
        {
            let pattern = filter.filter_pattern.as_deref().unwrap_or("");
            let actions: Vec<&str> = alarm
                .alarm_actions
                .iter()
                .map(String::as_str)
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .collect();
            acc.info.push(format!(
                "CloudWatch log group {group_name} metric filter {} (pattern {pattern:?}) links to CloudWatch alarm {} (ActionsEnabled=true, AlarmActions=[{}]).",
                filter.filter_name,
                alarm.alarm_name,
                actions.join(", ")
            ));
            continue;
        }

        if let Some((filter, alarm)) = candidate_pairs
            .iter()
            .copied()
            .find(|(_, alarm)| alarm_action_state(alarm) == AlarmActionState::ActionsEnabledOmitted)
        {
            acc.unproven.push(format!(
                "CloudWatch log group {group_name} required alert {req} matched alarm {} via metric filter {}, but DescribeAlarms omitted ActionsEnabled.",
                alarm.alarm_name, filter.filter_name
            ));
            continue;
        }

        if !candidate_pairs.is_empty() {
            for (filter, alarm) in candidate_pairs {
                match alarm_action_state(alarm) {
                    AlarmActionState::Disabled => acc.failures.push(format!(
                        "CloudWatch log group {group_name} alarm {} (linked to metric filter {}) has ActionsEnabled=false.",
                        alarm.alarm_name, filter.filter_name
                    )),
                    AlarmActionState::EmptyActions => acc.failures.push(format!(
                        "CloudWatch log group {group_name} alarm {} (linked to metric filter {}) has no AlarmActions configured.",
                        alarm.alarm_name, filter.filter_name
                    )),
                    AlarmActionState::Enabled | AlarmActionState::ActionsEnabledOmitted => {}
                }
            }
            continue;
        }

        if !matching_filters.is_empty() {
            acc.failures.push(format!(
                "CloudWatch log group {group_name} metric filter {req} has no linked CloudWatch metric alarm."
            ));
        } else if !matching_alarms.is_empty() {
            acc.failures.push(format!(
                "CloudWatch alarm {req} is not linked to any metric filter on log group {group_name}."
            ));
        } else {
            acc.failures.push(format!(
                "CloudWatch log group {group_name} is missing required metric filter or alarm {req}."
            ));
        }
    }
}

async fn verify_log_group_forwarding<S: Source>(
    source: &S,
    ctx: RegionRoutingContext<'_>,
    group_name: &str,
    alarms_cache: &mut RegionAlarmsCache,
    acc: &mut RegionAccumulator,
) {
    if !ctx.siem_patterns.is_empty() {
        match by(
            ctx.deadline,
            all_pages(|token| source.log_subscription_filters(ctx.region, group_name, token)),
        )
        .await
        {
            Ok(sub_filters) => {
                acc.read_any = true;
                let matched: Vec<String> = sub_filters
                    .iter()
                    .filter(|f| {
                        ctx.siem_patterns
                            .iter()
                            .any(|pat| destination_matches_siem_pattern(&f.destination_arn, pat))
                    })
                    .map(|f| format!("{} -> {}", f.filter_name, f.destination_arn))
                    .collect();
                if !matched.is_empty() {
                    acc.info.push(format!(
                        "CloudWatch log group {group_name} forwards to approved SIEM subscription filter(s): {}.",
                        matched.join(", ")
                    ));
                    return;
                }
                if ctx.required_alarms.is_empty() {
                    if sub_filters.is_empty() {
                        acc.failures.push(format!(
                            "CloudWatch log group {group_name} has no subscription filter forwarding to an approved SIEM destination ARN."
                        ));
                    } else {
                        let observed: Vec<&str> = sub_filters
                            .iter()
                            .map(|f| f.destination_arn.as_str())
                            .collect();
                        acc.failures.push(format!(
                            "CloudWatch log group {group_name} subscription filter destination(s) [{}] do not match any approved SIEM destination ARN.",
                            observed.join(", ")
                        ));
                    }
                    return;
                }
                acc.info.push(format!(
                    "CloudWatch log group {group_name} has no approved SIEM subscription filter; verifying required metric-filter alarms."
                ));
            }
            Err(error) => {
                acc.gaps
                    .push(Gap::call_for(SUBSCRIPTION_FILTERS_CALL, group_name, error));
                return;
            }
        }
    }

    if ctx.required_alarms.is_empty() {
        return;
    }

    let metric_filters = match by(
        ctx.deadline,
        all_pages(|token| source.log_metric_filters(ctx.region, group_name, token)),
    )
    .await
    {
        Ok(list) => {
            acc.read_any = true;
            list
        }
        Err(error) => {
            acc.gaps
                .push(Gap::call_for(METRIC_FILTERS_CALL, group_name, error));
            return;
        }
    };

    if alarms_cache.fetched.is_none() {
        let fetched = by(
            ctx.deadline,
            all_pages(|token| source.cloudwatch_metric_alarms(ctx.region, token)),
        )
        .await;
        match &fetched {
            Ok(_) => acc.read_any = true,
            Err(error) => {
                if !alarms_cache.gap_recorded {
                    acc.gaps.push(Gap::call(DESCRIBE_ALARMS_CALL, *error));
                    alarms_cache.gap_recorded = true;
                }
            }
        }
        alarms_cache.fetched = Some(fetched);
    }

    let Some(Ok(alarms)) = alarms_cache.fetched.as_ref() else {
        return;
    };

    evaluate_metric_filter_alarms(
        group_name,
        ctx.required_alarms,
        &metric_filters,
        alarms,
        acc,
    );
}

async fn evaluate_region_log_groups<S: Source>(
    source: &S,
    ctx: RegionRoutingContext<'_>,
    configured_groups: &[String],
    has_running_ec2: Option<bool>,
    lg_res: Option<&Result<Vec<LogGroup>, CallError>>,
    acc: &mut RegionAccumulator,
) -> RegionLogGroupsOutcome {
    let groups = match lg_res {
        Some(Ok(groups)) => {
            acc.read_any = true;
            groups
        }
        Some(Err(error)) => {
            acc.gaps.push(Gap::call(LOG_GROUPS_CALL, *error));
            return RegionLogGroupsOutcome::default();
        }
        None => {
            acc.gaps
                .push(Gap::call(LOG_GROUPS_CALL, CallError::Unavailable));
            return RegionLogGroupsOutcome::default();
        }
    };

    let mut matched_groups: BTreeMap<&str, &LogGroup> = BTreeMap::new();
    let mut missing_entries: Vec<&str> = Vec::new();
    for entry in configured_groups {
        let prefix = entry.trim();
        let mut found_for_entry = false;
        for group in groups {
            if group.name.trim().starts_with(prefix) {
                found_for_entry = true;
                matched_groups.insert(group.name.as_str(), group);
            }
        }
        if !found_for_entry {
            if has_running_ec2 == Some(true) {
                acc.failures.push(format!(
                    "Configured server CloudWatch log group or prefix {prefix} does not exist in this Region."
                ));
            } else {
                missing_entries.push(prefix);
            }
        }
    }

    if !missing_entries.is_empty() && has_running_ec2 == Some(false) {
        acc.info.push(format!(
            "No running EC2 servers in this Region; absent configured server CloudWatch log group or prefix ({}) does not fail this Region.",
            missing_entries.join(", ")
        ));
    }

    let missing_routing_target = ctx.siem_patterns.is_empty() && ctx.required_alarms.is_empty();
    let mut alarms_cache = RegionAlarmsCache::default();

    for group in matched_groups.values() {
        match group.retention_days {
            Some(days) if days > 0 => acc.info.push(format!(
                "CloudWatch log group {} has retentionInDays={days}.",
                group.name
            )),
            Some(days) => acc.failures.push(format!(
                "CloudWatch log group {} has non-positive retentionInDays ({days}).",
                group.name
            )),
            None => acc.failures.push(format!(
                "CloudWatch log group {} has no retentionInDays configured (Never Expire).",
                group.name
            )),
        }

        if !missing_routing_target {
            verify_log_group_forwarding(source, ctx, &group.name, &mut alarms_cache, acc).await;
        }
    }

    RegionLogGroupsOutcome {
        log_groups_read: true,
        matched: matched_groups.len(),
    }
}

fn attach_missing_routing_target(
    mut eval: Evaluation,
    settings: &Settings,
    region_count: usize,
) -> Evaluation {
    let mut blocking: Vec<&'static str> = Vec::new();
    if matches!(
        settings.get(SIEM_DESTINATION_ARNS.key).map(|s| &s.state),
        None | Some(State::Unset)
    ) {
        eval.facts.push(fact(
            "cw-siem-destination-arns",
            "SIEM subscription destination ARNs",
            test_settings::missing_setting_detail(&SIEM_DESTINATION_ARNS),
            "Test settings",
        ));
        blocking.push(SIEM_DESTINATION_ARNS.key);
    }
    if matches!(
        settings
            .get(REQUIRED_METRIC_FILTER_ALARMS.key)
            .map(|s| &s.state),
        None | Some(State::Unset)
    ) {
        eval.facts.push(fact(
            "cw-required-metric-filter-alarms",
            "Required metric filter or alarm names",
            test_settings::missing_setting_detail(&REQUIRED_METRIC_FILTER_ALARMS),
            "Test settings",
        ));
        blocking.push(REQUIRED_METRIC_FILTER_ALARMS.key);
    }
    if blocking.is_empty() {
        eval.facts.push(fact(
            "cw-server-log-routing-target",
            "Server log forwarding or alerting target",
            "Neither approved SIEM destination ARNs nor required metric-filter/alarm names are configured; configure at least one target to prove server log forwarding or alerting.",
            "Test settings",
        ));
        blocking.push(SIEM_DESTINATION_ARNS.key);
        blocking.push(REQUIRED_METRIC_FILTER_ALARMS.key);
    }
    if eval.outcome == Outcome::InsufficientEvidence {
        eval = eval.setting_not_set(region_count > 0, blocking);
    }
    eval
}

/// Evaluates `aws-cloudwatch-server-log-forwarding-and-alerts` (`ISM-1906`, `ISM-1907`).
pub(crate) async fn cloudwatch_server_log_forwarding_and_alerts<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    elb_exposure: &RegionalElbExposure,
    log_groups_by_region: Option<&RegionalLogGroups>,
    ssm_associations: &mut RegionalSsmAssociationsCache,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let queried_server_log_groups = settings.names(SERVER_LOG_GROUPS.key).unwrap_or_default();
    let queried_siem_destinations = settings
        .names(SIEM_DESTINATION_ARNS.key)
        .unwrap_or_default();
    let queried_required_alarms = settings
        .names(REQUIRED_METRIC_FILTER_ALARMS.key)
        .unwrap_or_default();
    let queried_verify_ssm_manage_agent =
        test_settings::parse_bool_setting(settings, VERIFY_SSM_MANAGE_AGENT.key).unwrap_or(true);

    let mut inputs = CloudWatchServerLogsInputs {
        queried_server_log_groups,
        queried_siem_destinations,
        queried_required_alarms,
        queried_verify_ssm_manage_agent,
        region_count: 0,
        regions_with_gaps: 0,
        running_internet_facing_ec2: 0,
        running_non_internet_facing_ec2: 0,
        failures: 0,
        unproven: 0,
    };

    match settings.get(SERVER_LOG_GROUPS.key).map(|s| &s.state) {
        None | Some(State::Unset) | Some(State::Default { .. }) => {
            return evaluate_unset_server_log_groups(settings, inputs);
        }
        Some(State::None) => {
            return evaluate_confirmed_no_server_log_groups(
                ec2_by_region,
                elb_exposure,
                settings,
                inputs,
            );
        }
        Some(State::Operator { .. }) => {}
    }

    let ec2_map: BTreeMap<&str, &Result<Vec<Ec2Instance>, CallError>> = ec2_by_region
        .iter()
        .map(|(region, res)| (region.as_str(), res))
        .collect();
    let lg_map: BTreeMap<&str, &Result<Vec<LogGroup>, CallError>> = log_groups_by_region
        .map(|list| {
            list.iter()
                .map(|(region, res)| (region.as_str(), res))
                .collect()
        })
        .unwrap_or_default();
    let regions_in_scope = ordered_regions(ec2_by_region, log_groups_by_region);
    inputs.region_count = regions_in_scope.len();

    let missing_routing_target =
        inputs.queried_siem_destinations.is_empty() && inputs.queried_required_alarms.is_empty();

    let mut matched_log_groups_total: usize = 0;
    let mut any_log_groups_read = false;
    let mut verdicts = Vec::with_capacity(regions_in_scope.len());
    for region in regions_in_scope {
        let mut acc = RegionAccumulator::default();

        let has_running_ec2 = match ec2_map.get(region).copied() {
            Some(Ok(instances)) => {
                acc.read_any = true;
                let running_total = instances.iter().filter(|i| i.running).count();
                if running_total == 0 {
                    acc.info.push(
                        "Running EC2 servers: 0 internet-facing (ISM-1906), 0 non-internet-facing (ISM-1907)."
                            .to_owned(),
                    );
                    Some(false)
                } else {
                    match elb_exposure.get(region) {
                        Some(exp) if exp.is_complete() => {
                            let (internet_facing, non_internet_facing) =
                                count_running_ec2_by_exposure(instances, &exp.targets);
                            inputs.running_internet_facing_ec2 = inputs
                                .running_internet_facing_ec2
                                .saturating_add(internet_facing);
                            inputs.running_non_internet_facing_ec2 = inputs
                                .running_non_internet_facing_ec2
                                .saturating_add(non_internet_facing);
                            acc.info.push(format!(
                                "Running EC2 servers: {internet_facing} internet-facing (ISM-1906), {non_internet_facing} non-internet-facing (ISM-1907)."
                            ));
                        }
                        Some(exp) => {
                            acc.read_any |= exp.read_any;
                            acc.gaps.extend(exp.gaps.iter().cloned());
                            acc.unproven.extend(exp.unproven.iter().cloned());
                            acc.info.push(format!(
                                "Running EC2 servers ({running_total}) exist in this Region, but load-balancer exposure could not be completely classified."
                            ));
                        }
                        None => {
                            acc.gaps
                                .push(Gap::call(ELB_V2_LOAD_BALANCERS_CALL, CallError::Unavailable));
                            acc.info.push(format!(
                                "Running EC2 servers ({running_total}) exist in this Region, but load-balancer exposure was not read."
                            ));
                        }
                    }
                    Some(true)
                }
            }
            Some(Err(error)) => {
                acc.gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
            None => {
                acc.gaps
                    .push(Gap::call(EC2_INSTANCES_CALL, CallError::Unavailable));
                None
            }
        };

        if !inputs.queried_verify_ssm_manage_agent {
            acc.info.push(
                "SSM AmazonCloudWatch-ManageAgent verification skipped (verify_ssm_manage_agent=false; alternate log shipper declared)."
                    .to_owned(),
            );
        } else if has_running_ec2 == Some(true) {
            verify_ssm_manage_agent(source, ssm_associations, region, deadline, &mut acc).await;
        } else if has_running_ec2 == Some(false) {
            acc.info.push(
                "No running EC2 servers in this Region; SSM AmazonCloudWatch-ManageAgent association not required."
                    .to_owned(),
            );
        }

        let ctx = RegionRoutingContext {
            region,
            siem_patterns: &inputs.queried_siem_destinations,
            required_alarms: &inputs.queried_required_alarms,
            deadline,
        };
        let lg_outcome = evaluate_region_log_groups(
            source,
            ctx,
            &inputs.queried_server_log_groups,
            has_running_ec2,
            lg_map.get(region).copied(),
            &mut acc,
        )
        .await;
        matched_log_groups_total = matched_log_groups_total.saturating_add(lg_outcome.matched);
        any_log_groups_read |= lg_outcome.log_groups_read;

        inputs.failures = inputs.failures.saturating_add(acc.failures.len());
        inputs.unproven = inputs.unproven.saturating_add(acc.unproven.len());
        if !acc.gaps.is_empty() {
            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
        }

        let verdict = if acc.info.is_empty() {
            RegionVerdict::Findings {
                failures: acc.failures,
                unproven: acc.unproven,
                read: acc.read_any,
                gaps: acc.gaps,
            }
        } else {
            RegionVerdict::Detailed {
                failures: acc.failures,
                unproven: acc.unproven,
                read: acc.read_any,
                gaps: acc.gaps,
                info: acc.info,
            }
        };
        verdicts.push((region.to_owned(), verdict));
    }

    let mut eval = regional(RULE_LABEL, RULE_SOURCE, verdicts);
    if inputs.region_count == 0 {
        eval.facts.push(fact(
            "cw-server-log-regions",
            "Selected AWS Regions",
            "No AWS Regions were selected for CloudWatch server log forwarding evaluation.",
            "AWS collector",
        ));
    }
    if matched_log_groups_total == 0 && any_log_groups_read && inputs.regions_with_gaps == 0 {
        inputs.failures = inputs.failures.saturating_add(1);
        eval.facts.push(fact(
            "cw-server-log-groups-matched",
            "Configured server log groups matched",
            format!(
                "None of the configured server_log_groups ({}) matched any CloudWatch log group in any selected Region.",
                inputs.queried_server_log_groups.join(", ")
            ),
            LOG_GROUPS_CALL,
        ));
    }

    eval.outcome = cw_server_logs_outcome(&inputs, settings);
    if missing_routing_target {
        eval = attach_missing_routing_target(eval, settings, inputs.region_count);
    }

    eval.with_judging(settings.clone(), to_judged_value(inputs))
}
