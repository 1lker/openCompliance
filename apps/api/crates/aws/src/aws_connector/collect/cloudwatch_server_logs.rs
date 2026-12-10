//! AWS CloudWatch server log forwarding and security alert wiring evaluation
//! (`aws-cloudwatch-server-log-forwarding-and-alerts`).
//!
//! Provides partial automated evidence for `ISM-1906` (internet-facing servers) and `ISM-1907`
//! (non-internet-facing servers) using read-only metadata APIs already in AWS `SecurityAudit`
//! without reading raw log event payloads (`logs:FilterLogEvents` is never called).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
            CallError, CloudWatchCompositeAlarm, CloudWatchMetricAlarm, Ec2Instance, LogGroup,
            LogMetricFilter, Source,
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
const DESCRIBE_COMPOSITE_ALARMS_CALL: &str = "CloudWatch DescribeAlarms (CompositeAlarm)";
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
    metric_fetched: Option<Result<Vec<CloudWatchMetricAlarm>, CallError>>,
    metric_gap_recorded: bool,
    composite_fetched: Option<Result<Vec<CloudWatchCompositeAlarm>, CallError>>,
    composite_gap_recorded: bool,
}

#[derive(Clone, Copy)]
struct RegionRoutingContext<'a> {
    region: &'a str,
    account_id: &'a str,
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

fn action_state_of(actions_enabled: Option<bool>, alarm_actions: &[String]) -> AlarmActionState {
    if actions_enabled == Some(false) {
        return AlarmActionState::Disabled;
    }
    let has_action = alarm_actions.iter().any(|a| !a.trim().is_empty());
    if !has_action {
        return AlarmActionState::EmptyActions;
    }
    match actions_enabled {
        Some(true) => AlarmActionState::Enabled,
        None => AlarmActionState::ActionsEnabledOmitted,
        Some(false) => AlarmActionState::Disabled,
    }
}

fn alarm_action_state(alarm: &CloudWatchMetricAlarm) -> AlarmActionState {
    action_state_of(alarm.actions_enabled, &alarm.alarm_actions)
}

fn composite_action_state(alarm: &CloudWatchCompositeAlarm) -> AlarmActionState {
    action_state_of(alarm.actions_enabled, &alarm.alarm_actions)
}

#[derive(Debug, PartialEq, Eq)]
enum RuleToken {
    LParen,
    RParen,
    Quoted(String),
    Word(String),
}

fn tokenize_alarm_rule(rule: &str) -> Option<Vec<RuleToken>> {
    let mut tokens = Vec::new();
    let mut chars = rule.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        match ch {
            '(' => {
                chars.next();
                tokens.push(RuleToken::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(RuleToken::RParen);
            }
            '"' => {
                chars.next();
                let mut value = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        let escaped = chars.next()?;
                        value.push(escaped);
                    } else if c == '"' {
                        closed = true;
                        break;
                    } else {
                        value.push(c);
                    }
                }
                if !closed {
                    return None;
                }
                tokens.push(RuleToken::Quoted(value));
            }
            _ => {
                let mut word = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || matches!(c, '(' | ')' | '"') {
                        break;
                    }
                    word.push(c);
                    chars.next();
                }
                tokens.push(RuleToken::Word(word));
            }
        }
    }
    Some(tokens)
}

/// Resolves a child alarm reference inside a CloudWatch composite `AlarmRule` (plain alarm name or
/// `arn:<partition>:cloudwatch:<region>:<account>:alarm:<name>`). Returns `None` for blank or
/// cross-Region / cross-account ARNs.
fn resolve_alarm_ref(raw_ref: &str, region: &str, account_id: &str) -> Option<String> {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("arn:") {
        let mut parts = trimmed.splitn(7, ':');
        let (
            Some("arn"),
            Some(partition),
            Some("cloudwatch"),
            Some(ref_region),
            Some(ref_account),
            Some("alarm"),
            Some(name),
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            return None;
        };
        let alarm_name = name.trim();
        if partition.starts_with("aws")
            && ref_region == region
            && ref_account == account_id
            && !alarm_name.is_empty()
        {
            Some(alarm_name.to_owned())
        } else {
            None
        }
    } else {
        Some(trimmed.to_owned())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleOp {
    LParen,
    Or,
    And,
    Not,
}

enum RuleValue {
    Const(bool),
    Expr {
        pos_refs: BTreeSet<String>,
        neg_refs: BTreeSet<String>,
    },
}

fn merge_sets(mut a: BTreeSet<String>, mut b: BTreeSet<String>) -> BTreeSet<String> {
    if a.len() < b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    a.extend(b);
    a
}

impl RuleValue {
    fn negate(self) -> Self {
        match self {
            Self::Const(value) => Self::Const(!value),
            Self::Expr { pos_refs, neg_refs } => Self::Expr {
                pos_refs: neg_refs,
                neg_refs: pos_refs,
            },
        }
    }

    fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Const(false), _) | (_, Self::Const(false)) => Self::Const(false),
            (Self::Const(true), other) | (other, Self::Const(true)) => other,
            (
                Self::Expr {
                    pos_refs: l_pos,
                    neg_refs: l_neg,
                },
                Self::Expr {
                    pos_refs: r_pos,
                    neg_refs: r_neg,
                },
            ) => Self::Expr {
                pos_refs: merge_sets(l_pos, r_pos),
                neg_refs: merge_sets(l_neg, r_neg),
            },
        }
    }

    fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Const(true), _) | (_, Self::Const(true)) => Self::Const(true),
            (Self::Const(false), other) | (other, Self::Const(false)) => other,
            (
                Self::Expr {
                    pos_refs: l_pos,
                    neg_refs: l_neg,
                },
                Self::Expr {
                    pos_refs: r_pos,
                    neg_refs: r_neg,
                },
            ) => Self::Expr {
                pos_refs: merge_sets(l_pos, r_pos),
                neg_refs: merge_sets(l_neg, r_neg),
            },
        }
    }

    fn into_positive_refs(self) -> BTreeSet<String> {
        match self {
            Self::Const(_) => BTreeSet::new(),
            Self::Expr { pos_refs, .. } => pos_refs,
        }
    }
}

fn apply_rule_op(op: RuleOp, values: &mut Vec<RuleValue>) -> Option<()> {
    match op {
        RuleOp::Not => {
            let value = values.pop()?;
            values.push(value.negate());
            Some(())
        }
        RuleOp::And => {
            let rhs = values.pop()?;
            let lhs = values.pop()?;
            values.push(lhs.and(rhs));
            Some(())
        }
        RuleOp::Or => {
            let rhs = values.pop()?;
            let lhs = values.pop()?;
            values.push(lhs.or(rhs));
            Some(())
        }
        RuleOp::LParen => None,
    }
}

/// Iteratively parses a CloudWatch composite alarm `AlarmRule` boolean expression on an explicit
/// stack, evaluates `TRUE` / `FALSE` constants (including absorption through `AND`, `OR`, and
/// `NOT`), and returns the child alarm names in `(region, account_id)` whose `ALARM` state can
/// move the composite into `ALARM`.
///
/// Source: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Create_Composite_Alarm.html
fn parse_alarm_rule_positive_refs(
    rule: &str,
    region: &str,
    account_id: &str,
) -> Option<BTreeSet<String>> {
    let tokens = tokenize_alarm_rule(rule)?;
    if tokens.is_empty() {
        return None;
    }
    let mut ops: Vec<RuleOp> = Vec::new();
    let mut values: Vec<RuleValue> = Vec::new();
    let mut expect_operand = true;
    let mut pos = 0usize;

    while pos < tokens.len() {
        if expect_operand {
            match &tokens[pos] {
                RuleToken::LParen => {
                    ops.push(RuleOp::LParen);
                    pos += 1;
                }
                RuleToken::Word(w) if w.eq_ignore_ascii_case("NOT") => {
                    ops.push(RuleOp::Not);
                    pos += 1;
                }
                RuleToken::Word(w) if w.eq_ignore_ascii_case("TRUE") => {
                    values.push(RuleValue::Const(true));
                    pos += 1;
                    expect_operand = false;
                }
                RuleToken::Word(w) if w.eq_ignore_ascii_case("FALSE") => {
                    values.push(RuleValue::Const(false));
                    pos += 1;
                    expect_operand = false;
                }
                RuleToken::Word(func)
                    if func.eq_ignore_ascii_case("ALARM")
                        || func.eq_ignore_ascii_case("OK")
                        || func.eq_ignore_ascii_case("INSUFFICIENT_DATA") =>
                {
                    if !matches!(tokens.get(pos + 1), Some(RuleToken::LParen)) {
                        return None;
                    }
                    let raw_ref = match tokens.get(pos + 2)? {
                        RuleToken::Quoted(s) | RuleToken::Word(s) => s.as_str(),
                        _ => return None,
                    };
                    if !matches!(tokens.get(pos + 3), Some(RuleToken::RParen)) {
                        return None;
                    }
                    let mut pos_refs = BTreeSet::new();
                    let mut neg_refs = BTreeSet::new();
                    if let Some(resolved) = resolve_alarm_ref(raw_ref, region, account_id) {
                        if func.eq_ignore_ascii_case("ALARM") {
                            pos_refs.insert(resolved);
                        } else if func.eq_ignore_ascii_case("OK") {
                            neg_refs.insert(resolved);
                        }
                    }
                    values.push(RuleValue::Expr { pos_refs, neg_refs });
                    pos += 4;
                    expect_operand = false;
                }
                _ => return None,
            }
        } else {
            match &tokens[pos] {
                RuleToken::Word(w) if w.eq_ignore_ascii_case("AND") => {
                    while matches!(ops.last(), Some(RuleOp::Not | RuleOp::And)) {
                        let op = ops.pop()?;
                        apply_rule_op(op, &mut values)?;
                    }
                    ops.push(RuleOp::And);
                    pos += 1;
                    expect_operand = true;
                }
                RuleToken::Word(w) if w.eq_ignore_ascii_case("OR") => {
                    while matches!(ops.last(), Some(RuleOp::Not | RuleOp::And | RuleOp::Or)) {
                        let op = ops.pop()?;
                        apply_rule_op(op, &mut values)?;
                    }
                    ops.push(RuleOp::Or);
                    pos += 1;
                    expect_operand = true;
                }
                RuleToken::RParen => {
                    loop {
                        match ops.pop()? {
                            RuleOp::LParen => break,
                            op => apply_rule_op(op, &mut values)?,
                        }
                    }
                    pos += 1;
                }
                _ => return None,
            }
        }
    }

    if expect_operand {
        return None;
    }
    while let Some(op) = ops.pop() {
        apply_rule_op(op, &mut values)?;
    }
    if values.len() != 1 {
        return None;
    }
    Some(values.pop()?.into_positive_refs())
}

fn unreadable_descendants<'a, 'b>(
    start_name: &'b str,
    children_of: &'b BTreeMap<&'a str, BTreeSet<String>>,
    unparseable_names: &BTreeSet<&'a str>,
) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    let mut visited: BTreeSet<&'b str> = BTreeSet::new();
    let mut queue: VecDeque<&'b str> = VecDeque::new();
    if !start_name.is_empty() && visited.insert(start_name) {
        queue.push_back(start_name);
    }
    while let Some(current) = queue.pop_front() {
        if let Some(&name) = unparseable_names.get(current) {
            found.insert(name);
        }
        if let Some(children) = children_of.get(current) {
            for child in children {
                let child_name = child.as_str();
                if !child_name.is_empty() && visited.insert(child_name) {
                    queue.push_back(child_name);
                }
            }
        }
    }
    found
}

fn feeding_composites<'a>(
    start_alarm_name: &str,
    parents_of: &BTreeMap<String, Vec<&'a CloudWatchCompositeAlarm>>,
) -> Vec<&'a CloudWatchCompositeAlarm> {
    let mut out = Vec::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    queue.push_back(start_alarm_name);
    while let Some(current) = queue.pop_front() {
        if let Some(parents) = parents_of.get(current) {
            for &parent in parents {
                let name = parent.alarm_name.trim();
                if !name.is_empty() && visited.insert(name) {
                    out.push(parent);
                    queue.push_back(name);
                }
            }
        }
    }
    out
}

fn format_actions(actions: &[String]) -> String {
    actions
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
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
                        acc.gaps.push(Gap::call(
                            ELB_V2_LOAD_BALANCERS_CALL,
                            CallError::Unavailable,
                        ));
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

#[allow(clippy::too_many_arguments)]
fn evaluate_metric_filter_alarms(
    region: &str,
    account_id: &str,
    group_name: &str,
    required_names: &[String],
    metric_filters: &[LogMetricFilter],
    alarms: &[CloudWatchMetricAlarm],
    composite_alarms: &[CloudWatchCompositeAlarm],
    acc: &mut RegionAccumulator,
) {
    let mut parents_of: BTreeMap<String, Vec<&CloudWatchCompositeAlarm>> = BTreeMap::new();
    let mut children_of: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut unparseable_composites: Vec<&CloudWatchCompositeAlarm> = Vec::new();
    let mut unparseable_names: BTreeSet<&str> = BTreeSet::new();
    for comp in composite_alarms {
        let comp_name = comp.alarm_name.trim();
        let parsed = comp
            .alarm_rule
            .as_deref()
            .map(str::trim)
            .filter(|rule| !rule.is_empty())
            .and_then(|rule| parse_alarm_rule_positive_refs(rule, region, account_id));
        match parsed {
            Some(child_refs) => {
                for child in &child_refs {
                    parents_of.entry(child.clone()).or_default().push(comp);
                }
                if !comp_name.is_empty() {
                    children_of
                        .entry(comp_name)
                        .or_default()
                        .extend(child_refs);
                }
            }
            None => {
                unparseable_composites.push(comp);
                if !comp_name.is_empty() {
                    unparseable_names.insert(comp_name);
                }
            }
        }
    }

    let is_potentially_enabled = |comp: &CloudWatchCompositeAlarm| {
        matches!(
            composite_action_state(comp),
            AlarmActionState::Enabled | AlarmActionState::ActionsEnabledOmitted
        )
    };
    let mut actionable_unreadable_names: BTreeSet<&str> = BTreeSet::new();
    let mut has_unnamed_actionable_unreadable = false;
    for comp in &unparseable_composites {
        let can_alert = is_potentially_enabled(comp)
            || feeding_composites(comp.alarm_name.trim(), &parents_of)
                .into_iter()
                .any(is_potentially_enabled);
        if can_alert {
            let name = comp.alarm_name.trim();
            if name.is_empty() {
                has_unnamed_actionable_unreadable = true;
            } else {
                actionable_unreadable_names.insert(name);
            }
        }
    }
    let actionable_unreadable_labels: Vec<&str> = actionable_unreadable_names
        .iter()
        .copied()
        .chain(has_unnamed_actionable_unreadable.then_some("(unnamed)"))
        .collect();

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
        let matching_composites: Vec<&CloudWatchCompositeAlarm> = composite_alarms
            .iter()
            .filter(|c| c.alarm_name.trim() == req)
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

        let mut composite_matches: Vec<(
            &LogMetricFilter,
            &CloudWatchMetricAlarm,
            &CloudWatchCompositeAlarm,
        )> = Vec::new();
        if !matching_composites.is_empty() {
            let mut seen_comp_triples: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
            for filter in metric_filters {
                for alarm in alarms {
                    if !alarm_links_to_filter(alarm, filter) {
                        continue;
                    }
                    let comps = feeding_composites(alarm.alarm_name.trim(), &parents_of);
                    for comp in &matching_composites {
                        if comps.iter().any(|c| c.alarm_name == comp.alarm_name)
                            && seen_comp_triples.insert((
                                filter.filter_name.as_str(),
                                alarm.alarm_name.as_str(),
                                comp.alarm_name.as_str(),
                            ))
                        {
                            composite_matches.push((filter, alarm, comp));
                        }
                    }
                }
            }
        }

        // 1. Direct metric alarm with enabled actions satisfies the required alert.
        if let Some((filter, alarm)) = candidate_pairs
            .iter()
            .copied()
            .find(|(_, alarm)| alarm_action_state(alarm) == AlarmActionState::Enabled)
        {
            let pattern = filter.filter_pattern.as_deref().unwrap_or("");
            acc.info.push(format!(
                "CloudWatch log group {group_name} metric filter {} (pattern {pattern:?}) links to CloudWatch alarm {} (ActionsEnabled=true, AlarmActions=[{}]).",
                filter.filter_name,
                alarm.alarm_name,
                format_actions(&alarm.alarm_actions),
            ));
            continue;
        }

        // 2. Metric alarm feeding an enabled composite alarm with actions satisfies the alert.
        let enabled_via_composite = candidate_pairs.iter().copied().find_map(|(filter, alarm)| {
            feeding_composites(alarm.alarm_name.trim(), &parents_of)
                .into_iter()
                .find(|comp| composite_action_state(comp) == AlarmActionState::Enabled)
                .map(|comp| (filter, alarm, comp))
        });
        if let Some((filter, alarm, comp)) = enabled_via_composite {
            let pattern = filter.filter_pattern.as_deref().unwrap_or("");
            acc.info.push(format!(
                "CloudWatch log group {group_name} metric filter {} (pattern {pattern:?}) links to CloudWatch metric alarm {} feeding composite alarm {} (ActionsEnabled=true, AlarmActions=[{}]).",
                filter.filter_name,
                alarm.alarm_name,
                comp.alarm_name,
                format_actions(&comp.alarm_actions),
            ));
            continue;
        }

        // 3. Required name directly matched an enabled composite alarm (or one feeding an enabled
        //    parent composite alarm) linked to a metric filter on this log group.
        let enabled_named_composite =
            composite_matches
                .iter()
                .copied()
                .find_map(|(filter, alarm, comp)| {
                    if composite_action_state(comp) == AlarmActionState::Enabled {
                        Some((filter, alarm, comp))
                    } else {
                        feeding_composites(comp.alarm_name.trim(), &parents_of)
                            .into_iter()
                            .find(|parent| {
                                composite_action_state(parent) == AlarmActionState::Enabled
                            })
                            .map(|parent| (filter, alarm, parent))
                    }
                });
        if let Some((filter, alarm, comp)) = enabled_named_composite {
            let pattern = filter.filter_pattern.as_deref().unwrap_or("");
            acc.info.push(format!(
                "CloudWatch log group {group_name} metric filter {} (pattern {pattern:?}) links to CloudWatch metric alarm {} feeding composite alarm {} (ActionsEnabled=true, AlarmActions=[{}]).",
                filter.filter_name,
                alarm.alarm_name,
                comp.alarm_name,
                format_actions(&comp.alarm_actions),
            ));
            continue;
        }

        // 4. Omitted ActionsEnabled on a candidate metric or feeding composite alarm -> unproven.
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
        let omitted_via_composite = candidate_pairs.iter().copied().find_map(|(filter, alarm)| {
            feeding_composites(alarm.alarm_name.trim(), &parents_of)
                .into_iter()
                .find(|comp| {
                    composite_action_state(comp) == AlarmActionState::ActionsEnabledOmitted
                })
                .map(|comp| (filter, alarm, comp))
        });
        if let Some((filter, alarm, comp)) = omitted_via_composite {
            acc.unproven.push(format!(
                "CloudWatch log group {group_name} required alert {req} matched metric alarm {} (filter {}) feeding composite alarm {}, but DescribeAlarms omitted ActionsEnabled.",
                alarm.alarm_name, filter.filter_name, comp.alarm_name
            ));
            continue;
        }
        let omitted_named_composite =
            composite_matches
                .iter()
                .copied()
                .find_map(|(filter, alarm, comp)| {
                    if composite_action_state(comp) == AlarmActionState::ActionsEnabledOmitted {
                        Some((filter, alarm, comp))
                    } else {
                        feeding_composites(comp.alarm_name.trim(), &parents_of)
                            .into_iter()
                            .find(|parent| {
                                composite_action_state(parent)
                                    == AlarmActionState::ActionsEnabledOmitted
                            })
                            .map(|parent| (filter, alarm, parent))
                    }
                });
        if let Some((filter, alarm, comp)) = omitted_named_composite {
            acc.unproven.push(format!(
                "CloudWatch log group {group_name} required alert {req} matched composite alarm {} (via metric alarm {} and filter {}), but DescribeAlarms omitted ActionsEnabled.",
                comp.alarm_name, alarm.alarm_name, filter.filter_name
            ));
            continue;
        }

        // 5. Linked metric/composite alarms exist, but none have a readable enabled action path.
        //    If any composite alarm that can alert (directly or through a nested composite chain)
        //    has an omitted, blank, or unparseable AlarmRule, wiring through it cannot be ruled
        //    out -> unproven (InsufficientEvidence), never Failed.
        if !candidate_pairs.is_empty() {
            if !actionable_unreadable_labels.is_empty() {
                acc.unproven.push(format!(
                    "CloudWatch log group {group_name} required alert {req} has no readable enabled action path, and composite alarm(s) {} reported an omitted, blank, or unrecognized AlarmRule.",
                    actionable_unreadable_labels.join(", ")
                ));
                continue;
            }
            for (filter, alarm) in candidate_pairs {
                let composites = feeding_composites(alarm.alarm_name.trim(), &parents_of);
                if composites.is_empty() {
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
                } else {
                    for comp in composites {
                        match composite_action_state(comp) {
                            AlarmActionState::Disabled => acc.failures.push(format!(
                                "CloudWatch log group {group_name} alarm {} (linked to metric filter {}) has no enabled actions and feeds composite alarm {} with ActionsEnabled=false.",
                                alarm.alarm_name, filter.filter_name, comp.alarm_name
                            )),
                            AlarmActionState::EmptyActions => acc.failures.push(format!(
                                "CloudWatch log group {group_name} alarm {} (linked to metric filter {}) has no enabled actions and feeds composite alarm {} with no AlarmActions configured.",
                                alarm.alarm_name, filter.filter_name, comp.alarm_name
                            )),
                            AlarmActionState::Enabled
                            | AlarmActionState::ActionsEnabledOmitted => {}
                        }
                    }
                }
            }
            continue;
        }

        if !composite_matches.is_empty() {
            if !actionable_unreadable_labels.is_empty() {
                acc.unproven.push(format!(
                    "CloudWatch log group {group_name} required composite alarm {req} has no readable enabled action path, and composite alarm(s) {} reported an omitted, blank, or unrecognized AlarmRule.",
                    actionable_unreadable_labels.join(", ")
                ));
                continue;
            }
            for (filter, alarm, comp) in composite_matches {
                match composite_action_state(comp) {
                    AlarmActionState::Disabled => acc.failures.push(format!(
                        "CloudWatch log group {group_name} composite alarm {} (fed by metric alarm {} via metric filter {}) has ActionsEnabled=false.",
                        comp.alarm_name, alarm.alarm_name, filter.filter_name
                    )),
                    AlarmActionState::EmptyActions => acc.failures.push(format!(
                        "CloudWatch log group {group_name} composite alarm {} (fed by metric alarm {} via metric filter {}) has no AlarmActions configured.",
                        comp.alarm_name, alarm.alarm_name, filter.filter_name
                    )),
                    AlarmActionState::Enabled | AlarmActionState::ActionsEnabledOmitted => {}
                }
            }
            continue;
        }

        // 6. No linked pair found for `req`.
        if !matching_filters.is_empty() {
            acc.failures.push(format!(
                "CloudWatch log group {group_name} metric filter {req} has no linked CloudWatch metric alarm."
            ));
        } else if !matching_alarms.is_empty() {
            acc.failures.push(format!(
                "CloudWatch alarm {req} is not linked to any metric filter on log group {group_name}."
            ));
        } else if !matching_composites.is_empty() {
            let mut unreadable_chain: BTreeSet<&str> = BTreeSet::new();
            for comp in &matching_composites {
                unreadable_chain.extend(unreadable_descendants(
                    comp.alarm_name.trim(),
                    &children_of,
                    &unparseable_names,
                ));
            }
            if !unreadable_chain.is_empty() {
                let names: Vec<&str> = unreadable_chain.into_iter().collect();
                if names.len() == 1 && names[0] == req {
                    acc.unproven.push(format!(
                        "CloudWatch composite alarm {req} reported an omitted, blank, or unrecognized AlarmRule."
                    ));
                } else {
                    acc.unproven.push(format!(
                        "CloudWatch composite alarm {req} could not be verified on log group {group_name} because composite alarm(s) {} reported an omitted, blank, or unrecognized AlarmRule.",
                        names.join(", ")
                    ));
                }
            } else {
                acc.failures.push(format!(
                    "CloudWatch composite alarm {req} is not linked to any metric filter on log group {group_name}."
                ));
            }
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

    if alarms_cache.metric_fetched.is_none() {
        let fetched = by(
            ctx.deadline,
            all_pages(|token| source.cloudwatch_metric_alarms(ctx.region, token)),
        )
        .await;
        match &fetched {
            Ok(_) => acc.read_any = true,
            Err(error) => {
                if !alarms_cache.metric_gap_recorded {
                    acc.gaps.push(Gap::call(DESCRIBE_ALARMS_CALL, *error));
                    alarms_cache.metric_gap_recorded = true;
                }
            }
        }
        alarms_cache.metric_fetched = Some(fetched);
    }

    let Some(Ok(alarms)) = alarms_cache.metric_fetched.as_ref() else {
        return;
    };

    if alarms_cache.composite_fetched.is_none() {
        let fetched = by(
            ctx.deadline,
            all_pages(|token| source.cloudwatch_composite_alarms(ctx.region, token)),
        )
        .await;
        match &fetched {
            Ok(_) => acc.read_any = true,
            Err(error) => {
                if !alarms_cache.composite_gap_recorded {
                    acc.gaps
                        .push(Gap::call(DESCRIBE_COMPOSITE_ALARMS_CALL, *error));
                    alarms_cache.composite_gap_recorded = true;
                }
            }
        }
        alarms_cache.composite_fetched = Some(fetched);
    }

    let Some(Ok(composite_alarms)) = alarms_cache.composite_fetched.as_ref() else {
        return;
    };

    evaluate_metric_filter_alarms(
        ctx.region,
        ctx.account_id,
        group_name,
        ctx.required_alarms,
        &metric_filters,
        alarms,
        composite_alarms,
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
                            acc.gaps.push(Gap::call(
                                ELB_V2_LOAD_BALANCERS_CALL,
                                CallError::Unavailable,
                            ));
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
            account_id: source.account_id(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alarm_rule_parser_extracts_positive_refs_handles_arns_and_excludes_suppressors() {
        let refs = parse_alarm_rule_positive_refs(
            r#"ALARM("ServerAlertA") OR ALARM(ServerAlertB) AND NOT ALARM("MaintenanceMode")"#,
            "us-east-1",
            "111122223333",
        )
        .unwrap();
        assert_eq!(
            refs,
            BTreeSet::from(["ServerAlertA".to_owned(), "ServerAlertB".to_owned()])
        );

        // ARN matching same region + account resolves; cross-region and cross-account ARNs are ignored.
        let arn_refs = parse_alarm_rule_positive_refs(
            r#"ALARM("arn:aws:cloudwatch:us-east-1:111122223333:alarm:Local:Alert") OR ALARM("arn:aws:cloudwatch:eu-west-1:111122223333:alarm:WrongRegion") OR ALARM("arn:aws:cloudwatch:us-east-1:999988887777:alarm:WrongAcct")"#,
            "us-east-1",
            "111122223333",
        )
        .unwrap();
        assert_eq!(arn_refs, BTreeSet::from(["Local:Alert".to_owned()]));

        // NOT OK(ref) and NOT (NOT ALARM(ref)) count; plain OK(ref) and INSUFFICIENT_DATA(ref) do not.
        let neg_refs = parse_alarm_rule_positive_refs(
            r#"NOT OK("NegOkAlarm") OR NOT (NOT ALARM("DoubleNeg")) OR OK("PlainOk") OR INSUFFICIENT_DATA("Insuff") OR NOT INSUFFICIENT_DATA("NegInsuff")"#,
            "us-east-1",
            "111122223333",
        )
        .unwrap();
        assert_eq!(
            neg_refs,
            BTreeSet::from(["DoubleNeg".to_owned(), "NegOkAlarm".to_owned()])
        );

        // Malformed rules return None.
        for bad in [
            "",
            "()",
            "ALARM(",
            "ALARM()",
            "ALARM(A) AND",
            "ALARM(A) NOT ALARM(B)",
            "ALARM(A) ALARM(B)",
            "(ALARM(A)",
            "ALARM(A))",
            "UNKNOWN(A)",
            "\"unclosed",
        ] {
            assert_eq!(
                parse_alarm_rule_positive_refs(bad, "us-east-1", "111122223333"),
                None,
                "malformed AlarmRule {bad:?} must fail parsing"
            );
        }
    }

    #[test]
    fn alarm_rule_parser_evaluates_boolean_constants_and_absorption() {
        let parse = |rule: &str| {
            parse_alarm_rule_positive_refs(rule, "us-east-1", "111122223333").unwrap()
        };

        // Conjunctions with constant FALSE (directly, via NOT TRUE, or via De Morgan) wire nothing.
        for dead in [
            r#"ALARM("x") AND FALSE"#,
            r#"FALSE AND ALARM("x")"#,
            r#"ALARM("x") AND NOT TRUE"#,
            r#"NOT (NOT ALARM("x") OR TRUE)"#,
            r#"NOT (OK("x") OR TRUE)"#,
            r#"(ALARM("x") OR ALARM("y")) AND FALSE"#,
            "FALSE",
            "NOT TRUE",
        ] {
            assert_eq!(
                parse(dead),
                BTreeSet::new(),
                "identically false rule {dead:?} must wire no alarm"
            );
        }

        // Disjunctions with constant TRUE no longer depend on other terms and wire nothing.
        for tautology in [
            r#"ALARM("x") OR TRUE"#,
            r#"TRUE OR ALARM("x")"#,
            r#"ALARM("x") OR NOT FALSE"#,
            r#"NOT (NOT ALARM("x") AND FALSE)"#,
            r#"NOT (OK("x") AND FALSE)"#,
            "TRUE",
            "NOT FALSE",
        ] {
            assert_eq!(
                parse(tautology),
                BTreeSet::new(),
                "identically true rule {tautology:?} must wire no alarm"
            );
        }

        // Constant identities and precedence preserve only alarms that can move the rule to ALARM.
        assert_eq!(parse(r#"ALARM("x") AND TRUE"#), BTreeSet::from(["x".to_owned()]));
        assert_eq!(parse(r#"ALARM("x") OR FALSE"#), BTreeSet::from(["x".to_owned()]));
        assert_eq!(
            parse(r#"NOT (NOT ALARM("x") OR FALSE)"#),
            BTreeSet::from(["x".to_owned()])
        );
        assert_eq!(
            parse(r#"NOT (OK("x") OR FALSE)"#),
            BTreeSet::from(["x".to_owned()])
        );
        assert_eq!(
            parse(r#"(ALARM("x") AND FALSE) OR ALARM("y")"#),
            BTreeSet::from(["y".to_owned()])
        );
        assert_eq!(
            parse(r#"(ALARM("x") OR TRUE) AND ALARM("y")"#),
            BTreeSet::from(["y".to_owned()])
        );
        assert_eq!(
            parse(r#"ALARM("a") OR ALARM("b") AND FALSE"#),
            BTreeSet::from(["a".to_owned()])
        );
        assert_eq!(
            parse(r#"ALARM("a") AND FALSE OR ALARM("b")"#),
            BTreeSet::from(["b".to_owned()])
        );
    }

    #[test]
    fn alarm_rule_parser_handles_deeply_nested_rules_without_stack_overflow() {
        const DEPTH: usize = 20_000;
        let handle = std::thread::Builder::new()
            .name("alarm-rule-deep-nesting".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                let nested_parens = format!(
                    "{}ALARM(\"DeepAlarm\"){}",
                    "(".repeat(DEPTH),
                    ")".repeat(DEPTH)
                );
                assert_eq!(
                    parse_alarm_rule_positive_refs(&nested_parens, "us-east-1", "111122223333"),
                    Some(BTreeSet::from(["DeepAlarm".to_owned()]))
                );

                let even_nots = format!("{}ALARM(\"DeepAlarm\")", "NOT ".repeat(DEPTH));
                assert_eq!(
                    parse_alarm_rule_positive_refs(&even_nots, "us-east-1", "111122223333"),
                    Some(BTreeSet::from(["DeepAlarm".to_owned()]))
                );

                let odd_nots = format!("{}ALARM(\"DeepAlarm\")", "NOT ".repeat(DEPTH + 1));
                assert_eq!(
                    parse_alarm_rule_positive_refs(&odd_nots, "us-east-1", "111122223333"),
                    Some(BTreeSet::new())
                );

                let unclosed = format!("{}ALARM(\"DeepAlarm\")", "(".repeat(DEPTH));
                assert_eq!(
                    parse_alarm_rule_positive_refs(&unclosed, "us-east-1", "111122223333"),
                    None
                );
            })
            .expect("spawn deep nesting test thread");
        handle
            .join()
            .expect("deep nesting test must not overflow stack");
    }
}
