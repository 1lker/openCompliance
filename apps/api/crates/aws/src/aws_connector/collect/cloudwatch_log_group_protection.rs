//! `aws-cloudwatch-log-group-protection@1` (`ISM-1815` / SOC 2 `CC6.1` / ISO 27001 `A.8.2`,
//! `A.8.15` / GDPR `ART-32`):
//!
//! Verifies per selected Region that every in-scope security CloudWatch Log Group (matching
//! `security_log_group_prefixes` union CloudTrail `CloudWatchLogsLogGroupArn` targets):
//! 1. Enables deletion protection (`deletionProtectionEnabled = true`; `false` or omitted fails).
//! 2. Retains logs for at least `min_retention_days` (with never-expire log groups governed by
//!    `allow_never_expire`).
//! 3. Restricts CloudWatch Logs delete, retention, and deletion-protection modification IAM
//!    permissions (`logs:DeleteLogGroup`, `logs:DeleteLogStream`,
//!    `logs:PutLogGroupDeletionProtection`, `logs:PutRetentionPolicy`,
//!    `logs:DeleteRetentionPolicy`) to `approved_log_admin_principals`.
//!
//! Never reads or emits log event contents (`logs:FilterLogEvents` is out of scope).

use super::Failure;
use std::collections::{BTreeMap, BTreeSet};

use super::{
    Evaluation, Gap, RegionVerdict, RegionalLogGroups, RegionalTrails, fact,
    iam::Authorizations,
    log_iam_guard::{
        CLOUDWATCH_LOGS_TAMPER_ACTIONS, ProtectedResourceArn, ProtectedScope, aws_partition,
        build_iam_log_admin_guard_fact,
    },
    regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::normalize_token,
        essential_eight_settings::{
            CW_APPROVED_LOG_ADMIN_PRINCIPALS, CW_LOG_GROUP_ALLOW_NEVER_EXPIRE,
            CW_LOG_GROUP_MIN_RETENTION_DAYS, CW_SECURITY_LOG_GROUP_PREFIXES,
            CloudWatchLogGroupProtectionInputs, cw_log_group_protection_outcome, to_judged_value,
        },
        source::{CallError, LogGroup},
    },
    connector_contract::Outcome,
    test_settings::{self, Settings},
};

const DESCRIBE_TRAILS_CALL: &str = "CloudTrail DescribeTrails";
const DESCRIBE_LOG_GROUPS_CALL: &str = "CloudWatch Logs DescribeLogGroups";
const EVIDENCE_SOURCE: &str = "AWS CloudTrail DescribeTrails, CloudWatch Logs DescribeLogGroups, and IAM GetAccountAuthorizationDetails";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedLogGroupArn {
    region: String,
    account: String,
    name: String,
}

/// Parses a CloudWatch Logs log-group ARN of the form
/// `arn:<partition>:logs:<region>:<account>:log-group:<name>` (with optional trailing `:*` or
/// `:log-stream:...`).
///
/// Source: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html
fn parse_cw_log_group_arn(raw: &str) -> Option<ParsedLogGroupArn> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("arn:")?;
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("logs"), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    if !partition.starts_with("aws")
        || region.is_empty()
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let after_prefix = resource.strip_prefix("log-group:")?;
    let name = after_prefix.split(':').next().unwrap_or("").trim();
    if name.is_empty() {
        return None;
    }
    Some(ParsedLogGroupArn {
        region: region.to_owned(),
        account: account.to_owned(),
        name: name.to_owned(),
    })
}

fn canonical_log_group_base_arn(group: &LogGroup, region: &str, account_id: &str) -> String {
    if let Some(raw) = group
        .arn
        .as_deref()
        .map(str::trim)
        .filter(|arn| !arn.is_empty())
    {
        return raw.strip_suffix(":*").unwrap_or(raw).to_owned();
    }
    format!(
        "arn:{}:logs:{region}:{account_id}:log-group:{}",
        aws_partition(region),
        group.name
    )
}

/// Evaluates `aws-cloudwatch-log-group-protection@1` (`ISM-1815`) across all selected Regions.
pub(crate) fn cloudwatch_log_group_protection(
    account_id: &str,
    trails_by_region: &RegionalTrails,
    log_groups_by_region: Option<&RegionalLogGroups>,
    authorizations: &Result<Authorizations, CallError>,
    settings: &Settings,
) -> Evaluation {
    let configured_prefixes = settings.names(CW_SECURITY_LOG_GROUP_PREFIXES.key);
    let queried_prefixes = configured_prefixes.clone().unwrap_or_default();
    let min_retention_days = settings.days(CW_LOG_GROUP_MIN_RETENTION_DAYS.key);
    let allow_never_expire =
        test_settings::parse_bool_setting(settings, CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key);
    let approved_set: Option<BTreeSet<String>> = settings
        .names(CW_APPROVED_LOG_ADMIN_PRINCIPALS.key)
        .map(|list| {
            list.into_iter()
                .map(|p| normalize_token(&p))
                .filter(|p| !p.is_empty())
                .collect()
        });

    let region_count = log_groups_by_region.map_or(trails_by_region.len(), Vec::len);
    let selected_regions: BTreeSet<&str> = match log_groups_by_region {
        Some(log_groups) => log_groups.iter().map(|(r, _)| r.as_str()).collect(),
        None => trails_by_region.iter().map(|(r, _)| r.as_str()).collect(),
    };
    let mut trail_errors_by_region: BTreeMap<&str, CallError> = BTreeMap::new();
    let mut cloudtrail_targets_by_region: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut account_unproven_notes: Vec<String> = Vec::new();
    let mut seen_trail_log_arns: BTreeSet<String> = BTreeSet::new();
    let mut has_cloudtrail_linked_groups = false;
    let mut any_list_error = false;
    let mut any_unproven = false;
    let mut observed_any = false;

    if region_count > 0 {
        for (region, trails_res) in trails_by_region {
            match trails_res {
                Err(error) => {
                    any_list_error = true;
                    trail_errors_by_region.insert(region.as_str(), *error);
                }
                Ok(trails) => {
                    observed_any = true;
                    for trail in trails {
                        let Some(raw_arn) = trail
                            .cloudwatch_logs_log_group_arn
                            .as_deref()
                            .map(str::trim)
                            .filter(|arn| !arn.is_empty())
                        else {
                            continue;
                        };
                        if !seen_trail_log_arns.insert(raw_arn.to_owned()) {
                            continue;
                        }
                        has_cloudtrail_linked_groups = true;
                        match parse_cw_log_group_arn(raw_arn) {
                            None => {
                                any_unproven = true;
                                account_unproven_notes.push(format!(
                                    "CloudTrail trail {} references unparseable CloudWatchLogsLogGroupArn '{raw_arn}'.",
                                    trail.name
                                ));
                            }
                            Some(parsed) if parsed.account != account_id => {
                                any_unproven = true;
                                account_unproven_notes.push(format!(
                                    "CloudTrail trail {} delivers to cross-account CloudWatch Log Group '{raw_arn}' which cannot be inspected from account {account_id}.",
                                    trail.name
                                ));
                            }
                            Some(parsed) if !selected_regions.contains(parsed.region.as_str()) => {
                                any_unproven = true;
                                account_unproven_notes.push(format!(
                                    "CloudTrail trail {} delivers to CloudWatch Log Group {} in uninspected Region {}.",
                                    trail.name, parsed.name, parsed.region
                                ));
                            }
                            Some(parsed) => {
                                cloudtrail_targets_by_region
                                    .entry(parsed.region)
                                    .or_default()
                                    .insert(parsed.name);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut in_scope_group_count: usize = 0;
    let mut unprotected_groups: usize = 0;
    let mut never_expire_groups: usize = 0;
    let mut min_finite_retention_days: Option<i64> = None;
    let mut protected_log_group_arns: Vec<ProtectedResourceArn> = Vec::new();
    let mut unmatched_prefixes: BTreeSet<&str> =
        queried_prefixes.iter().map(String::as_str).collect();
    let mut verdicts: Vec<(String, RegionVerdict)> = Vec::with_capacity(region_count);

    match log_groups_by_region {
        Some(log_groups) => {
            for (region, groups_res) in log_groups {
                let mut gaps: Vec<Gap> = Vec::new();
                if let Some(&trail_err) = trail_errors_by_region.get(region.as_str()) {
                    gaps.push(Gap::call(DESCRIBE_TRAILS_CALL, trail_err));
                }

                let groups = match groups_res {
                    Err(error) => {
                        any_list_error = true;
                        if gaps.is_empty() {
                            verdicts.push((
                                region.clone(),
                                RegionVerdict::Unread(*error, DESCRIBE_LOG_GROUPS_CALL.to_owned()),
                            ));
                        } else {
                            gaps.push(Gap::call(DESCRIBE_LOG_GROUPS_CALL, *error));
                            verdicts.push((
                                region.clone(),
                                RegionVerdict::Findings {
                                    failures: Vec::new(),
                                    unproven: Vec::new(),
                                    read: false,
                                    gaps,
                                },
                            ));
                        }
                        continue;
                    }
                    Ok(groups) => {
                        observed_any = true;
                        groups
                    }
                };

                let mut failures: Vec<Failure> = Vec::new();
                let mut unproven: Vec<String> = Vec::new();
                let mut info: Vec<String> = Vec::new();

                let by_name: BTreeMap<&str, &LogGroup> = groups
                    .iter()
                    .filter(|g| !g.name.is_empty())
                    .map(|g| (g.name.as_str(), g))
                    .collect();

                let ct_targets = cloudtrail_targets_by_region.get(region.as_str());
                if let Some(targets) = ct_targets {
                    for target_name in targets {
                        if !by_name.contains_key(target_name.as_str()) {
                            any_unproven = true;
                            unproven.push(format!(
                                "CloudTrail-linked CloudWatch Log Group {target_name} was not returned by DescribeLogGroups in {region}."
                            ));
                        }
                    }
                }

                let mut matched_in_region: usize = 0;
                for group in by_name.values() {
                    unmatched_prefixes.retain(|prefix| !group.name.starts_with(prefix));
                    let matches_prefix = queried_prefixes.iter().any(|prefix| {
                        !prefix.is_empty() && group.name.starts_with(prefix.as_str())
                    });
                    let matches_cloudtrail =
                        ct_targets.is_some_and(|targets| targets.contains(group.name.as_str()));
                    if !matches_prefix && !matches_cloudtrail {
                        continue;
                    }

                    matched_in_region = matched_in_region.saturating_add(1);
                    in_scope_group_count = in_scope_group_count.saturating_add(1);

                    let base_arn = canonical_log_group_base_arn(group, region, account_id);
                    protected_log_group_arns.push(ProtectedResourceArn::Exact(base_arn.clone()));
                    protected_log_group_arns
                        .push(ProtectedResourceArn::Prefix(format!("{base_arn}:")));

                    // 1. Deletion protection must be explicitly true.
                    match group.deletion_protection_enabled {
                        Some(true) => {}
                        Some(false) => {
                            unprotected_groups = unprotected_groups.saturating_add(1);
                            failures.push(Failure::regional("log-group", region, &group.name, format!(
                                "CloudWatch Log Group {} in {region} has deletionProtectionEnabled=false.",
                                group.name
                            )));
                        }
                        None => {
                            unprotected_groups = unprotected_groups.saturating_add(1);
                            failures.push(Failure::regional("log-group", region, &group.name, format!(
                                "CloudWatch Log Group {} in {region} omitted deletionProtectionEnabled (deletion protection is not enabled).",
                                group.name
                            )));
                        }
                    }

                    // 2. Retention period check against min_retention_days and allow_never_expire.
                    match group.retention_days {
                        Some(days) if days > 0 => {
                            let days_i64 = i64::from(days);
                            min_finite_retention_days = Some(match min_finite_retention_days {
                                Some(current) => current.min(days_i64),
                                None => days_i64,
                            });
                            if let Some(required) = min_retention_days
                                && days_i64 < i64::from(required)
                            {
                                failures.push(Failure::regional("log-group", region, &group.name, format!(
                                    "CloudWatch Log Group {} in {region} has retentionInDays={days}, below configured minimum {required} days.",
                                    group.name
                                )));
                            }
                        }
                        Some(invalid) => {
                            any_unproven = true;
                            unproven.push(format!(
                                "CloudWatch Log Group {} in {region} reported non-positive retentionInDays={invalid}.",
                                group.name
                            ));
                        }
                        None => {
                            never_expire_groups = never_expire_groups.saturating_add(1);
                            match allow_never_expire {
                                Some(true) => {}
                                Some(false) => failures.push(Failure::regional("log-group", region, &group.name, format!(
                                    "CloudWatch Log Group {} in {region} has no retention policy (never expires), which is disallowed by allow_never_expire=false.",
                                    group.name
                                ))),
                                None => unproven.push(format!(
                                    "CloudWatch Log Group {} in {region} has no retention policy (never expires) and allow_never_expire is not configured.",
                                    group.name
                                )),
                            }
                        }
                    }

                    info.push(format!(
                        "LogGroup (Region={region}, logGroupName={}, logGroupArn={}, deletionProtectionEnabled={}, retentionInDays={}, kmsKeyId={}).",
                        group.name,
                        group.arn.as_deref().unwrap_or(&base_arn),
                        group
                            .deletion_protection_enabled
                            .map_or("omitted", |b| if b { "true" } else { "false" }),
                        group
                            .retention_days
                            .map_or_else(|| "never-expire".to_owned(), |d| d.to_string()),
                        group.kms_key_id.as_deref().unwrap_or("none"),
                    ));
                }

                if matched_in_region == 0
                    && failures.is_empty()
                    && unproven.is_empty()
                    && gaps.is_empty()
                {
                    info.push(format!(
                        "No in-scope security CloudWatch Log Group matched in {region}."
                    ));
                }

                verdicts.push((
                    region.clone(),
                    RegionVerdict::Detailed {
                        failures,
                        unproven,
                        read: true,
                        gaps,
                        info,
                    },
                ));
            }
        }
        None => {
            for (region, trails_res) in trails_by_region {
                match trails_res {
                    Err(error) => {
                        verdicts.push((
                            region.clone(),
                            RegionVerdict::Unread(*error, DESCRIBE_TRAILS_CALL.to_owned()),
                        ));
                    }
                    Ok(_) => {
                        verdicts.push((
                            region.clone(),
                            RegionVerdict::Detailed {
                                failures: Vec::new(),
                                unproven: Vec::new(),
                                read: true,
                                gaps: Vec::new(),
                                info: vec![format!(
                                    "No security_log_group_prefixes or CloudTrail-linked CloudWatch Log Groups were present in {region}; DescribeLogGroups was skipped."
                                )],
                            },
                        ));
                    }
                }
            }
        }
    }

    let mut eval = regional("CloudWatch Log Group protection", EVIDENCE_SOURCE, verdicts);

    if !account_unproven_notes.is_empty() {
        eval.facts.push(fact(
            "cloudtrail-log-group-targets",
            "CloudTrail CloudWatch Log Group targets",
            account_unproven_notes.join(" "),
            DESCRIBE_TRAILS_CALL,
        ));
    }

    // Step 3: Evaluate IAM GetAccountAuthorizationDetails against protected log group ARNs.
    let scopes = vec![ProtectedScope {
        actions: CLOUDWATCH_LOGS_TAMPER_ACTIONS,
        resources: protected_log_group_arns,
    }];

    let iam_outcome = build_iam_log_admin_guard_fact(
        authorizations,
        &scopes,
        account_id,
        None,
        approved_set.as_ref(),
        "CloudWatch Logs delete, retention, or deletion-protection modification permissions",
        &mut observed_any,
        &mut eval.coverage,
    );
    eval.facts.push(iam_outcome.fact);

    // The settings hold for every account, so a prefix may well name log groups of another one. It
    // is named, because it may also be misspelled.
    if in_scope_group_count > 0 && !any_list_error && !unmatched_prefixes.is_empty() {
        let prefixes: Vec<&str> = unmatched_prefixes.into_iter().collect();
        eval.facts.push(fact(
            "unmatched-log-group-prefixes",
            "Prefixes without a log group",
            format!(
                "No log group in the selected Regions of this account starts with: {}. Check the spelling, unless these log groups are in another account.",
                prefixes.join(", ")
            ),
            DESCRIBE_LOG_GROUPS_CALL,
        ));
    }

    // Step 4: Build judged inputs and synchronize live outcome with the offline replay judge.
    let inputs = CloudWatchLogGroupProtectionInputs {
        account_id: account_id.to_owned(),
        queried_prefixes,
        has_cloudtrail_linked_groups,
        region_count,
        in_scope_group_count,
        any_list_error,
        any_unproven,
        unprotected_groups,
        never_expire_groups,
        min_finite_retention_days: if in_scope_group_count == never_expire_groups {
            None
        } else {
            min_finite_retention_days
        },
        iam_read: iam_outcome.iam_read,
        any_iam_policy_unread: iam_outcome.any_iam_policy_unread,
        iam_holders: iam_outcome.iam_holders,
        omitted_iam_holders: 0,
    };

    eval.outcome = cw_log_group_protection_outcome(&inputs, settings);

    if in_scope_group_count == 0 {
        if configured_prefixes.is_none() {
            eval.facts.push(fact(
                "security-log-group-prefixes",
                "Security CloudWatch Log Group prefixes",
                test_settings::missing_setting_detail(&CW_SECURITY_LOG_GROUP_PREFIXES),
                "Test settings",
            ));
            if eval.outcome == Outcome::InsufficientEvidence {
                eval = eval.setting_not_set(observed_any, [CW_SECURITY_LOG_GROUP_PREFIXES.key]);
            }
        } else {
            eval.facts.push(fact(
                "in-scope-security-log-groups",
                "In-scope security CloudWatch Log Groups",
                "No CloudWatch Log Group in the selected Regions matched the configured security_log_group_prefixes or CloudTrail CloudWatchLogsLogGroupArn targets.",
                DESCRIBE_LOG_GROUPS_CALL,
            ));
        }
    }

    if min_retention_days.is_none() {
        eval.facts.push(fact(
            "min-retention-days",
            "Minimum CloudWatch Log Group retention",
            test_settings::missing_setting_detail(&CW_LOG_GROUP_MIN_RETENTION_DAYS),
            "Test settings",
        ));
        if eval.outcome == Outcome::InsufficientEvidence {
            eval = eval.setting_not_set(observed_any, [CW_LOG_GROUP_MIN_RETENTION_DAYS.key]);
        }
    }

    if never_expire_groups > 0 && allow_never_expire.is_none() {
        eval.facts.push(fact(
            "allow-never-expire",
            "Allow CloudWatch Log Groups with no expiry",
            test_settings::missing_setting_detail(&CW_LOG_GROUP_ALLOW_NEVER_EXPIRE),
            "Test settings",
        ));
        if eval.outcome == Outcome::InsufficientEvidence {
            eval = eval.setting_not_set(observed_any, [CW_LOG_GROUP_ALLOW_NEVER_EXPIRE.key]);
        }
    }

    if approved_set.is_none() {
        eval.facts.push(fact(
            "approved-log-admin-principals",
            "Approved log administrator principals",
            test_settings::missing_setting_detail(&CW_APPROVED_LOG_ADMIN_PRINCIPALS),
            "Test settings",
        ));
        if eval.outcome == Outcome::InsufficientEvidence {
            eval = eval.setting_not_set(observed_any, [CW_APPROVED_LOG_ADMIN_PRINCIPALS.key]);
        }
    }

    eval.resources_from_facts(
        !any_unproven
            && !any_list_error
            && approved_set.is_some()
            && min_retention_days.is_some()
            && in_scope_group_count > 0
            && (never_expire_groups == 0 || allow_never_expire.is_some()),
    );
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}
