//! Essential Eight AWS tests covering Amazon Inspector v2, AWS Systems Manager (SSM),
//! Amazon CloudWatch Logs, and AWS Security Hub CSPM runtime support controls.
//!
//! Every numeric SLA or scanning cadence comes from [`crate::aws_connector::essential_eight_constants`]
//! with its exact ISM control ID; unset organisation-specific parameters return
//! `insufficient_evidence` rather than inventing defaults.

use super::Failure;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use tokio::time::Instant;

use super::{
    Evaluation, Fact, Gap, RegionVerdict, RegionalLogGroups, RegionalSecurityHub,
    RegionalSsmAssociationsCache, all_pages, by, cached_ssm_associations, fact, rds::counted,
    regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::{
            CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS, DAILY_SCAN_INTERVAL_HOURS,
            FORTNIGHTLY_SCAN_INTERVAL_DAYS, INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS,
            LINUX_APP_CONTROL_LOG_MARKERS, ONE_MONTH_REMEDIATION_DAYS,
            SECURITY_HUB_RUNTIME_CONTROLS, WINDOWS_APP_CONTROL_CHANNELS, WINDOWS_DOTNET35_FEATURES,
            WINDOWS_IE11_FEATURES, WINDOWS_POWERSHELL_V2_FEATURES, exceeds_days_checked,
            exceeds_hours_checked, normalize_token,
        },
        essential_eight_settings::{
            APP_CONTROL_ASSOCIATION, APP_CONTROL_COMPLIANCE_TYPE,
            CW_APP_CONTROL_EVENT_WINDOW_HOURS, CW_APP_CONTROL_PARAMETER,
            CloudWatchAppControlInputs, InspectorScanningCoverageInputs,
            RELEASE_CURRENCY_OVERRIDES, REQUIRE_EC2_HYBRID_DISCOVERY, RecordedSsmOs,
            RecordedSsmOsCurrency, SUPPORT_DATE_OVERRIDES, SsmAppControlInputs,
            SsmOsCurrencyInputs, SsmOsEolInputs, inspector_scanning_coverage_outcome,
            to_judged_value,
        },
        left_out::{self, LeftOut},
        rules,
        source::{
            CallError, Ec2Instance, InspectorAccountStatus, LogGroup, ManagedInstance,
            SecurityHubControlStatus, Source, StandardStatus,
        },
    },
    connector_contract::{Outcome, RuleIdentity},
    lifecycle_catalog::{
        self, CurrencyProvenance, CurrencyStatus, DecisionProvenance, SupportStatus,
    },
    test_settings::{self, Parameter, Settings},
};

const EC2_INSTANCES_CALL: &str = "EC2 DescribeInstances";
const INSPECTOR_STATUS_CALL: &str = "Inspector2 BatchGetAccountStatus";
const INSPECTOR_FINDINGS_CALL: &str = "Inspector2 ListFindings";
const INSPECTOR_COVERAGE_CALL: &str = "Inspector2 ListCoverage";
const INSPECTOR_CONFIG_CALL: &str = "Inspector2 GetConfiguration";
const SSM_INSTANCES_CALL: &str = "SSM DescribeInstanceInformation";
const SSM_INVENTORY_CALL: &str = "SSM ListInventoryEntries";
const SSM_COMPLIANCE_CALL: &str = "SSM ListComplianceItems";
const SSM_ASSOCIATIONS_CALL: &str = "SSM ListAssociations";
const SSM_DESCRIBE_ASSOC_CALL: &str = "SSM DescribeAssociation";
const SSM_PARAMETER_CALL: &str = "SSM GetParameter";
const LOG_GROUPS_CALL: &str = "CloudWatch Logs DescribeLogGroups";
const FILTER_LOG_EVENTS_CALL: &str = "CloudWatch Logs FilterLogEvents";
const SECURITYHUB_HUB_CALL: &str = "Security Hub DescribeHub";
const SECURITYHUB_STANDARDS_CALL: &str = "Security Hub GetEnabledStandards";
const SECURITYHUB_CONTROLS_CALL: &str = "Security Hub BatchGetSecurityControls";
const SECURITYHUB_FINDINGS_CALL: &str = "Security Hub GetFindings";

/// What both Inspector tests say when Inspector is on without any of their scan types.
const NOTHING_SCANNED: &str = "Inspector is enabled but scans none of EC2, ECR and Lambda, so it looks for no vulnerabilities there.";
/// What both Inspector tests say when running servers are not scanned.
const EC2_NOT_SCANNED: &str =
    "Inspector EC2 scanning is not enabled while running EC2 instances exist.";

pub(crate) type RegionalEc2 = Vec<(String, Result<Vec<Ec2Instance>, CallError>)>;
pub(crate) type RegionalManaged = Vec<(String, Result<Vec<ManagedInstance>, CallError>)>;
pub(crate) type RegionalInspectorStatus = Vec<(String, Result<InspectorAccountStatus, CallError>)>;

/// The tests that judge every running server.
const SERVER_RULES: [RuleIdentity; 8] = [
    rules::INSPECTOR_VULNERABILITY_SLA,
    rules::INSPECTOR_SCANNING_COVERAGE,
    rules::SSM_APP_CONTROL_COMPLIANCE,
    rules::SSM_OS_VERSION_AND_EOL,
    rules::SSM_OS_RELEASE_CURRENCY,
    rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
    rules::EC2_IMDSV2,
];
/// The tests that judge every running Windows server.
const WINDOWS_SERVER_RULES: [RuleIdentity; 9] = [
    rules::SSM_WINDOWS_FEATURE_INVENTORY,
    rules::INSPECTOR_VULNERABILITY_SLA,
    rules::INSPECTOR_SCANNING_COVERAGE,
    rules::SSM_APP_CONTROL_COMPLIANCE,
    rules::SSM_OS_VERSION_AND_EOL,
    rules::SSM_OS_RELEASE_CURRENCY,
    rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
    rules::EC2_IMDSV2,
];
/// The tests that judge every server Systems Manager knows.
const MANAGED_SERVER_RULES: [RuleIdentity; 3] = [
    rules::SSM_APP_CONTROL_COMPLIANCE,
    rules::SSM_OS_VERSION_AND_EOL,
    rules::SSM_OS_RELEASE_CURRENCY,
];
/// The tests that judge every Windows server Systems Manager knows.
const MANAGED_WINDOWS_SERVER_RULES: [RuleIdentity; 4] = [
    rules::SSM_WINDOWS_FEATURE_INVENTORY,
    rules::SSM_APP_CONTROL_COMPLIANCE,
    rules::SSM_OS_VERSION_AND_EOL,
    rules::SSM_OS_RELEASE_CURRENCY,
];

/// Reads EC2 instances once per selected Region for reuse across Inspector and SSM rules.
pub(crate) async fn read_ec2_instances<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalEc2 {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let listing = by(
            deadline,
            all_pages(|token| source.ec2_instances(region, token)),
        )
        .await
        .map(|mut listed| {
            source.inspector_feed().servers(region, &listed);
            for server in &mut listed {
                let rules: &[RuleIdentity] = if server.is_windows {
                    &WINDOWS_SERVER_RULES
                } else {
                    &SERVER_RULES
                };
                server.left_out =
                    source
                        .left_out()
                        .meet(rules, (left_out::SERVERS, region), &server.id, None);
                if server.left_out && server.running {
                    source.left_out().runs(region, &server.id);
                }
            }
            listed
        });
        out.push((region.clone(), listing));
    }
    out
}

/// Reads SSM managed instances once per selected Region for reuse across SSM rules.
pub(crate) async fn read_managed_instances<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalManaged {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let listing = by(
            deadline,
            all_pages(|token| source.managed_instances(region, token)),
        )
        .await
        .map(|listed| {
            source.left_out().keep_each(
                |server| match server
                    .platform_type
                    .as_deref()
                    .map(normalize_token)
                    .as_deref()
                {
                    None | Some("" | "windows") => &MANAGED_WINDOWS_SERVER_RULES,
                    Some(_) => &MANAGED_SERVER_RULES,
                },
                (left_out::SERVERS, region),
                listed,
                |server| &server.id,
            )
        });
        out.push((region.clone(), listing));
    }
    out
}

/// Reads Inspector v2 account status once per selected Region for reuse across Inspector rules.
pub(crate) async fn read_inspector_status<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalInspectorStatus {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let status = by(deadline, source.inspector_account_status(region)).await;
        source.inspector_feed().status(region, &status);
        out.push((region.clone(), status));
    }
    out
}

fn is_enabled(status: Option<&str>) -> bool {
    status.is_some_and(|s| normalize_token(s) == "enabled")
}

/// Normalized IDs of EC2 instances that EC2 reports as not running (`running == false`), which
/// are excluded from the Systems Manager checks (Decision 6).
fn non_running_ec2_ids(ec2: Option<&[Ec2Instance]>) -> BTreeSet<String> {
    ec2.map(|list| {
        list.iter()
            .filter(|inst| !inst.running)
            .map(|inst| normalize_token(&inst.id))
            .collect()
    })
    .unwrap_or_default()
}

/// "other " where members left out a server of the Region, so that no sentence says a Region runs no
/// server when one was left out.
pub(crate) fn other(ec2: Option<&[Ec2Instance]>) -> &'static str {
    if ec2.is_some_and(|list| list.iter().any(|server| server.left_out)) {
        "other "
    } else {
        ""
    }
}

/// A test that would pass although nothing it judges is left does not apply. What it found about a
/// service itself stands.
pub(crate) fn not_applicable_when_nothing_left(
    mut evaluation: Evaluation,
    left_out: &LeftOut,
    rule: RuleIdentity,
    judged: usize,
) -> Evaluation {
    let nothing_left = left_out.nothing_left(rule, judged);
    if nothing_left
        && evaluation.outcome == Outcome::Passed
        && evaluation.coverage.state() == crate::connector_contract::CoverageState::Complete
    {
        evaluation.outcome = Outcome::NotApplicable;
    }
    evaluation
}

/// Helper to build a Region verdict from failures, unproven items, and read gaps.
pub(crate) fn settle_region(
    failures: Vec<Failure>,
    unproven: Vec<String>,
    gaps: Vec<Gap>,
    read: bool,
    passes: String,
) -> RegionVerdict {
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        RegionVerdict::Pass(passes)
    } else {
        RegionVerdict::Findings {
            failures,
            unproven,
            read,
            gaps,
        }
    }
}

/// Whether Inspector scans none of the workloads its two tests cover.
fn inspector_scans_nothing(status: &InspectorAccountStatus) -> bool {
    [
        &status.ec2_status,
        &status.ecr_status,
        &status.lambda_status,
    ]
    .into_iter()
    .all(|scan| !is_enabled(scan.as_deref()))
}

/// The scan types Inspector does not report as enabled. `skip_ec2` leaves EC2 out where another
/// sentence of the result already names it.
fn inspector_scan_types_off(status: &InspectorAccountStatus, skip_ec2: bool) -> Vec<&'static str> {
    let lambda = is_enabled(status.lambda_status.as_deref());
    let mut off = Vec::new();
    if !skip_ec2 && !is_enabled(status.ec2_status.as_deref()) {
        off.push("EC2");
    }
    if !is_enabled(status.ecr_status.as_deref()) {
        off.push("ECR");
    }
    if !lambda {
        off.push("Lambda");
    } else if !is_enabled(status.lambda_code_status.as_deref()) {
        off.push("Lambda code");
    }
    off
}

/// Adds the scan types that are off to what a Region's result says.
fn name_scan_types_off(verdict: RegionVerdict, off: &[&str]) -> RegionVerdict {
    if off.is_empty() {
        return verdict;
    }
    let note = format!(
        "Inspector scanning is not reported as enabled for {}, so this result says nothing about vulnerabilities there.",
        off.join(", ")
    );
    match verdict {
        RegionVerdict::Pass(passes) => RegionVerdict::Pass(format!("{passes} {note}")),
        RegionVerdict::Findings {
            failures,
            unproven,
            read,
            gaps,
        } => RegionVerdict::Detailed {
            failures,
            unproven,
            read,
            gaps,
            info: vec![note],
        },
        RegionVerdict::Detailed {
            failures,
            unproven,
            read,
            gaps,
            mut info,
        } => {
            info.push(note);
            RegionVerdict::Detailed {
                failures,
                unproven,
                read,
                gaps,
                info,
            }
        }
        other => other,
    }
}

/// #1 `aws-inspector-vulnerability-sla`
/// (`ISM-1690`, `ISM-1693`, `ISM-1876`, `ISM-1694`, `ISM-1695`, `ISM-1696`, `ISM-1877`, `ISM-1902`).
pub(crate) async fn inspector_vulnerability_sla<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    status_by_region: &RegionalInspectorStatus,
    deadline: Instant,
) -> Evaluation {
    let now = source.utc_now();
    let mut judged: usize = 0;
    let mut verdicts = Vec::with_capacity(status_by_region.len());
    for ((region, status_res), (_, ec2_res)) in status_by_region.iter().zip(ec2_by_region.iter()) {
        let status = match status_res {
            Err(error) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, INSPECTOR_STATUS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(status) => status,
        };
        if !is_enabled(status.account_status.as_deref()) {
            verdicts.push((
                region.clone(),
                RegionVerdict::Insufficient(
                    "Amazon Inspector is not enabled in this Region (paid service).".to_owned(),
                ),
            ));
            continue;
        }
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut ec2_public: Option<BTreeMap<String, bool>> = None;
        match ec2_res {
            Ok(instances) => {
                let map = instances
                    .iter()
                    .map(|inst| (normalize_token(&inst.id), inst.public_ip))
                    .collect();
                ec2_public = Some(map);
            }
            Err(error) => gaps.push(Gap::call(EC2_INSTANCES_CALL, *error)),
        }
        let ec2_unscanned = !is_enabled(status.ec2_status.as_deref())
            && ec2_res
                .as_ref()
                .is_ok_and(|instances| instances.iter().any(|inst| inst.running));
        let mut scan_types_off = inspector_scan_types_off(status, ec2_unscanned);
        if ec2_unscanned {
            unproven.push(EC2_NOT_SCANNED.to_owned());
        } else if inspector_scans_nothing(status) {
            scan_types_off.clear();
            unproven.push(NOTHING_SCANNED.to_owned());
        }
        let findings = match by(
            deadline,
            all_pages(|token| source.inspector_findings(region, token)),
        )
        .await
        {
            Ok(mut items) => {
                source.inspector_feed().findings(region, &items);
                items.retain(|finding| {
                    finding.status.as_deref().map(normalize_token).as_deref() != Some("suppressed")
                });
                let left_out = source.left_out();
                // A server's ID is unique across accounts and Regions.
                for finding in &items {
                    left_out.belongs(
                        &[rules::INSPECTOR_VULNERABILITY_SLA],
                        (left_out::SERVERS, region),
                        finding.resource_id.as_deref().unwrap_or_default(),
                        &format!("inspector-finding/{region}/{}", finding.id),
                    );
                }
                let items = left_out.keep(
                    &[rules::INSPECTOR_VULNERABILITY_SLA],
                    (left_out::SERVERS, region),
                    items,
                    |finding| finding.resource_id.as_deref().unwrap_or_default(),
                );
                left_out.keep_mentions(rules::INSPECTOR_VULNERABILITY_SLA, items, |finding| {
                    finding.resource_id.as_deref()
                })
            }
            Err(error) => {
                gaps.push(Gap::call(INSPECTOR_FINDINGS_CALL, error));
                verdicts.push((
                    region.clone(),
                    name_scan_types_off(
                        settle_region(failures, unproven, gaps, true, String::new()),
                        &scan_types_off,
                    ),
                ));
                continue;
            }
        };
        let servers = ec2_res.as_ref().map_or(0, |list| {
            list.iter().filter(|server| server.judged()).count()
        });
        let mut checked_count: usize = 0;
        for finding in &findings {
            let status_norm = finding.status.as_deref().map(normalize_token);
            match status_norm.as_deref() {
                Some("active") => {}
                Some("suppressed" | "closed") => continue,
                _ => {
                    unproven.push(format!(
                        "Inspector finding {} reported an unknown or missing status.",
                        finding.id
                    ));
                    continue;
                }
            }
            let type_norm = finding.finding_type.as_deref().map(normalize_token);
            match type_norm.as_deref() {
                Some("package_vulnerability" | "code_vulnerability") => {}
                Some("network_reachability") => continue,
                _ => {
                    unproven.push(format!(
                        "Inspector finding {} reported an unknown or missing finding type.",
                        finding.id
                    ));
                    continue;
                }
            }
            let fix_norm = finding.fix_available.as_deref().map(normalize_token);
            match fix_norm.as_deref() {
                Some("yes" | "partial") => {}
                Some("no") => continue,
                _ => {
                    unproven.push(format!(
                        "Inspector finding {} did not report a documented fixAvailable state.",
                        finding.id
                    ));
                    continue;
                }
            }
            let severity_norm = finding.severity.as_deref().map(normalize_token);
            let is_critical_severity = match severity_norm.as_deref() {
                Some("critical") => true,
                Some("high" | "medium" | "low" | "informational") => false,
                Some("untriaged") => {
                    unproven.push(format!(
                        "Inspector finding {} has severity UNTRIAGED and cannot be passed.",
                        finding.id
                    ));
                    continue;
                }
                _ => {
                    unproven.push(format!(
                        "Inspector finding {} reported an unknown or missing severity.",
                        finding.id
                    ));
                    continue;
                }
            };
            let vendor_critical = finding
                .vendor_severity
                .as_deref()
                .is_some_and(|v| normalize_token(v) == "critical");
            let exploit_norm = finding.exploit_available.as_deref().map(normalize_token);
            let is_exploited = match exploit_norm.as_deref() {
                Some("yes") => true,
                Some("no") => false,
                _ if is_critical_severity || vendor_critical => false,
                _ => {
                    unproven.push(format!(
                        "Inspector finding {} did not report a documented exploitAvailable state.",
                        finding.id
                    ));
                    continue;
                }
            };
            let ref_ts: Option<DateTime<chrono::Utc>> =
                match (finding.vendor_created_at, finding.first_observed_at) {
                    (Some(v), Some(f)) => Some(v.max(f)),
                    (Some(v), None) => Some(v),
                    (None, Some(f)) => Some(f),
                    (None, None) => None,
                };
            let Some(ref_ts) = ref_ts else {
                unproven.push(format!(
                    "Inspector finding {} omitted both vendorCreatedAt and firstObservedAt.",
                    finding.id
                ));
                continue;
            };
            let label = match (
                finding.vulnerability_id.as_deref(),
                finding.resource_id.as_deref(),
            ) {
                (Some(cve), Some(res)) => format!("finding {} ({cve}) on {res}", finding.id),
                (Some(cve), None) => format!("finding {} ({cve})", finding.id),
                (None, Some(res)) => format!("finding {} on {res}", finding.id),
                (None, None) => format!("finding {}", finding.id),
            };
            let Some(next_checked) = checked_count.checked_add(1) else {
                unproven.push("Inspector finding count overflowed.".to_owned());
                break;
            };
            checked_count = next_checked;

            if is_critical_severity || vendor_critical || is_exploited {
                match exceeds_hours_checked(now, ref_ts, CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS) {
                    Some(true) => failures.push(Failure::regional("inspector-finding", region, &finding.id, format!(
                        "Critical or exploited {label} exceeds the {CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS}-hour SLA."
                    ))),
                    Some(false) => {}
                    None => unproven.push(format!(
                        "Critical or exploited {label} has a future or invalid observation timestamp."
                    )),
                }
                continue;
            }
            let resource_type_norm = finding.resource_type.as_deref().map(normalize_token);
            let sla_days = match resource_type_norm.as_deref() {
                Some("aws_ecr_container_image" | "aws_lambda_function") => {
                    Some(INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS)
                }
                Some("aws_ec2_instance") => match (&ec2_public, finding.resource_id.as_deref()) {
                    (Some(map), Some(id)) => match map.get(&normalize_token(id)) {
                        Some(true) => Some(INTERNET_FACING_NON_CRITICAL_REMEDIATION_DAYS),
                        Some(false) => Some(ONE_MONTH_REMEDIATION_DAYS),
                        None => {
                            unproven.push(format!(
                                "Exposure of EC2 instance {id} for {label} could not be determined from EC2 DescribeInstances."
                            ));
                            None
                        }
                    },
                    (None, _) => None,
                    (Some(_), None) => {
                        unproven.push(format!(
                            "Inspector {label} omitted the EC2 instance ID needed to determine exposure."
                        ));
                        None
                    }
                },
                _ => {
                    unproven.push(format!(
                        "Inspector {label} reported an unrecognized or missing resource type."
                    ));
                    None
                }
            };
            if let Some(limit_days) = sla_days {
                match exceeds_days_checked(now, ref_ts, limit_days) {
                    Some(true) => failures.push(Failure::regional(
                        "inspector-finding",
                        region,
                        &finding.id,
                        format!(
                            "Non-critical {label} exceeds the {limit_days}-day remediation SLA."
                        ),
                    )),
                    Some(false) => {}
                    None => unproven.push(format!(
                        "Non-critical {label} has a future or invalid observation timestamp."
                    )),
                }
            }
        }
        judged = judged.saturating_add(servers).saturating_add(checked_count);
        let passes = if checked_count == 0 {
            "Inspector is enabled; no active fixable vulnerability findings.".to_owned()
        } else {
            format!(
                "Inspector is enabled; {} active fixable {} evaluated within Essential Eight SLAs.",
                checked_count,
                if checked_count == 1 {
                    "finding"
                } else {
                    "findings"
                }
            )
        };
        verdicts.push((
            region.clone(),
            name_scan_types_off(
                settle_region(failures, unproven, gaps, true, passes),
                &scan_types_off,
            ),
        ));
    }
    let mut calls =
        "Amazon Inspector v2 BatchGetAccountStatus, ListFindings and EC2 DescribeInstances";
    if judged == 0
        && !source
            .left_out()
            .of(rules::INSPECTOR_VULNERABILITY_SLA.id)
            .is_empty()
    {
        // Images and functions without a finding are judged too, but only the coverage names them.
        calls = "Amazon Inspector v2 BatchGetAccountStatus, ListFindings, ListCoverage and EC2 DescribeInstances";
        for (region, verdict) in &mut verdicts {
            if !matches!(verdict, RegionVerdict::Pass(_)) {
                continue;
            }
            match by(
                deadline,
                all_pages(|token| source.inspector_coverage(region, token)),
            )
            .await
            {
                Ok(rows) => {
                    let covered = source
                        .left_out()
                        .keep_mentions(rules::INSPECTOR_VULNERABILITY_SLA, rows, |row| {
                            Some(&row.resource_id)
                        })
                        .iter()
                        .filter(|row| {
                            let is = |value: &Option<String>, expected: &str| {
                                value
                                    .as_deref()
                                    .map(|value| normalize_token(value) == expected)
                            };
                            is(&row.resource_type, "aws_ec2_instance") == Some(false)
                                && is(&row.status_code, "active") == Some(true)
                        })
                        .count();
                    judged = judged.saturating_add(covered);
                }
                Err(error) => {
                    *verdict = RegionVerdict::Unread(error, INSPECTOR_COVERAGE_CALL.to_owned());
                }
            }
        }
    }
    not_applicable_when_nothing_left(
        regional("Amazon Inspector vulnerability SLAs", calls, verdicts),
        source.left_out(),
        rules::INSPECTOR_VULNERABILITY_SLA,
        judged,
    )
}

/// #3 `aws-inspector-scanning-coverage`
/// (`ISM-1698`, `ISM-1700`, `ISM-1701`, `ISM-1702`).
pub(crate) async fn inspector_scanning_coverage<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    status_by_region: &RegionalInspectorStatus,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let now = source.utc_now();
    let require_hybrid =
        test_settings::parse_bool_setting(settings, REQUIRE_EC2_HYBRID_DISCOVERY.key)
            .unwrap_or(false);
    let region_count = status_by_region.len().min(ec2_by_region.len());
    let mut inputs = InspectorScanningCoverageInputs {
        region_count,
        regions_with_gaps: 0,
        unconditional_failures: 0,
        unproven: 0,
        ec2_ssm_agent_based_regions: 0,
        nothing_left: false,
    };
    let mut judged: usize = 0;
    let mut verdicts = Vec::with_capacity(region_count);
    for ((region, status_res), (_, ec2_res)) in status_by_region.iter().zip(ec2_by_region.iter()) {
        let status = match status_res {
            Err(error) => {
                inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, INSPECTOR_STATUS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(status) => status,
        };
        if !is_enabled(status.account_status.as_deref()) {
            inputs.unproven = inputs.unproven.saturating_add(1);
            verdicts.push((
                region.clone(),
                RegionVerdict::Insufficient(
                    "Amazon Inspector is not enabled in this Region (paid service).".to_owned(),
                ),
            ));
            continue;
        }
        let mut failures = Vec::new();
        let mut unconditional_region_failures: usize = 0;
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut info = Vec::new();

        let ec2_enabled = is_enabled(status.ec2_status.as_deref());
        let ecr_enabled = is_enabled(status.ecr_status.as_deref());
        let mut ec2_mode_summary: Option<String> = None;
        let mut ec2_is_ssm_agent_based = false;

        if ec2_enabled || ecr_enabled {
            match by(deadline, source.inspector_configuration(region)).await {
                Ok(config) => {
                    if ecr_enabled {
                        match config.ecr_rescan_duration.as_deref().map(normalize_token) {
                            Some(ref d) if matches!(d.as_str(), "scan_on_push" | "disabled") => {
                                unconditional_region_failures =
                                    unconditional_region_failures.saturating_add(1);
                                failures.push(Failure::from(format!(
                                    "ECR scanning uses {d} instead of continuous vulnerability rescanning."
                                )));
                            }
                            Some(ref d)
                                if matches!(
                                    d.as_str(),
                                    "lifetime"
                                        | "days_3"
                                        | "days_7"
                                        | "days_14"
                                        | "days_30"
                                        | "days_60"
                                        | "days_90"
                                        | "days_180"
                                ) => {}
                            Some(other) => unproven.push(format!(
                                "Inspector GetConfiguration reported an undocumented ECR rescanDuration: {other}."
                            )),
                            None => unproven.push(
                                "Inspector GetConfiguration did not report ECR rescanDuration."
                                    .to_owned(),
                            ),
                        }
                    }

                    if ec2_enabled {
                        let mode_norm = config
                            .ec2_scan_mode
                            .as_deref()
                            .map(normalize_token)
                            .filter(|s| !s.is_empty());
                        let status_norm = config
                            .ec2_scan_mode_status
                            .as_deref()
                            .map(normalize_token)
                            .filter(|s| !s.is_empty());
                        match (mode_norm.as_deref(), status_norm.as_deref()) {
                            (None, None) => unproven.push(
                                "Inspector GetConfiguration omitted ec2Configuration.scanModeState while EC2 scanning is enabled."
                                    .to_owned(),
                            ),
                            (Some("ec2_hybrid"), Some("success")) => {
                                ec2_mode_summary =
                                    Some("EC2 scan mode: EC2_HYBRID (SUCCESS).".to_owned());
                            }
                            (Some("ec2_ssm_agent_based"), Some("success")) => {
                                ec2_is_ssm_agent_based = true;
                                inputs.ec2_ssm_agent_based_regions =
                                    inputs.ec2_ssm_agent_based_regions.saturating_add(1);
                                ec2_mode_summary = Some(
                                    "EC2 scan mode: EC2_SSM_AGENT_BASED (SUCCESS).".to_owned(),
                                );
                                if require_hybrid {
                                    failures.push(Failure::from(format!(
                                        "EC2 scan mode is EC2_SSM_AGENT_BASED (SUCCESS), which fails because {} is enabled; switch to EC2_HYBRID for automatic agentless and agent discovery.",
                                        REQUIRE_EC2_HYBRID_DISCOVERY.key
                                    )));
                                }
                            }
                            (Some("ec2_hybrid"), Some("pending")) => unproven.push(
                                "Inspector EC2 scan mode EC2_HYBRID has scanModeStatus PENDING; automatic discovery mode is not yet active."
                                    .to_owned(),
                            ),
                            (Some("ec2_ssm_agent_based"), Some("pending")) => unproven.push(
                                "Inspector EC2 scan mode EC2_SSM_AGENT_BASED has scanModeStatus PENDING; EC2 discovery mode transition is still pending."
                                    .to_owned(),
                            ),
                            (Some(mode @ ("ec2_hybrid" | "ec2_ssm_agent_based")), None) => {
                                unproven.push(format!(
                                    "Inspector EC2 scan mode {} omitted ec2Configuration.scanModeState.scanModeStatus.",
                                    mode.to_ascii_uppercase()
                                ));
                            }
                            (Some(mode @ ("ec2_hybrid" | "ec2_ssm_agent_based")), Some(other)) => {
                                unproven.push(format!(
                                    "Inspector EC2 scan mode {} reported an undocumented scanModeStatus: {other}.",
                                    mode.to_ascii_uppercase()
                                ));
                            }
                            (None, Some(state)) => unproven.push(format!(
                                "Inspector GetConfiguration omitted ec2Configuration.scanModeState.scanMode (scanModeStatus: {}).",
                                state.to_ascii_uppercase()
                            )),
                            (Some(other_mode), Some(state)) => unproven.push(format!(
                                "Inspector GetConfiguration reported an undocumented EC2 scanMode: {other_mode} (scanModeStatus: {}).",
                                state.to_ascii_uppercase()
                            )),
                            (Some(other_mode), None) => unproven.push(format!(
                                "Inspector GetConfiguration reported an undocumented EC2 scanMode ({other_mode}) and omitted scanModeStatus."
                            )),
                        }
                    }
                }
                Err(error) => gaps.push(Gap::call(INSPECTOR_CONFIG_CALL, error)),
            }
        }
        let running_ec2: Option<Vec<&Ec2Instance>> = match ec2_res {
            Ok(instances) => Some(instances.iter().filter(|inst| inst.running).collect()),
            Err(error) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
        };
        let mut others = other(ec2_res.as_ref().ok().map(Vec::as_slice));
        let covered = match by(
            deadline,
            all_pages(|token| source.inspector_coverage(region, token)),
        )
        .await
        {
            Ok(items) => {
                source.inspector_feed().coverage(region, &items);
                let listed = items.len();
                let kept = source.left_out().keep_mentions(
                    rules::INSPECTOR_SCANNING_COVERAGE,
                    items,
                    |row| Some(&row.resource_id),
                );
                if kept.len() < listed {
                    others = "other ";
                }
                Some(kept)
            }
            Err(error) => {
                gaps.push(Gap::call(INSPECTOR_COVERAGE_CALL, error));
                None
            }
        };

        let mut ec2_package_cov: BTreeMap<String, _> = BTreeMap::new();
        let mut online_checked: usize = 0;
        let mut ec2_checked: usize = 0;
        let mut ec2_unscanned = false;

        if let Some(covered_rows) = &covered {
            for row in covered_rows {
                let rtype = row.resource_type.as_deref().map(normalize_token);
                let stype = row.scan_type.as_deref().map(normalize_token);
                let status_code = row.status_code.as_deref().map(normalize_token);
                match rtype.as_deref() {
                    Some("aws_ec2_instance") if stype.as_deref() == Some("package") => {
                        ec2_package_cov.insert(normalize_token(&row.resource_id), row);
                    }
                    Some(
                        "aws_ecr_container_image" | "aws_ecr_repository" | "aws_lambda_function",
                    ) => {
                        let Some(next) = online_checked.checked_add(1) else {
                            unproven.push("Covered resource count overflowed.".to_owned());
                            break;
                        };
                        online_checked = next;
                        if status_code.as_deref() != Some("active") {
                            let reason = row.status_reason.as_deref().unwrap_or("unknown");
                            unconditional_region_failures =
                                unconditional_region_failures.saturating_add(1);
                            failures.push(Failure::regional(
                                "inspector-resource",
                                region,
                                &row.resource_id,
                                format!(
                                    "Covered resource {} has scan status {} ({reason}).",
                                    row.resource_id,
                                    row.status_code.as_deref().unwrap_or("missing")
                                ),
                            ));
                        } else if let Some(last_scan) = row.last_scanned_at {
                            match exceeds_hours_checked(now, last_scan, DAILY_SCAN_INTERVAL_HOURS) {
                                Some(true) => {
                                    unconditional_region_failures =
                                        unconditional_region_failures.saturating_add(1);
                                    failures.push(Failure::regional("inspector-resource", region, &row.resource_id, format!(
                                        "Online service resource {} has not been scanned within {DAILY_SCAN_INTERVAL_HOURS} hours.",
                                        row.resource_id
                                    )));
                                }
                                Some(false) => {}
                                None => unproven.push(format!(
                                    "Online service resource {} reported a future or invalid lastScannedAt timestamp.",
                                    row.resource_id
                                )),
                            }
                        } else {
                            unproven.push(format!(
                                "Active covered resource {} omitted lastScannedAt.",
                                row.resource_id
                            ));
                        }
                    }
                    _ => {}
                }
            }

            if let Some(running) = running_ec2 {
                if !running.is_empty() && !ec2_enabled {
                    ec2_unscanned = true;
                    unproven.push(EC2_NOT_SCANNED.to_owned());
                } else {
                    for inst in running.into_iter().filter(|inst| inst.judged()) {
                        let Some(next) = ec2_checked.checked_add(1) else {
                            unproven.push("Running EC2 instance count overflowed.".to_owned());
                            break;
                        };
                        ec2_checked = next;
                        let Some(row) = ec2_package_cov.get(&normalize_token(&inst.id)) else {
                            unconditional_region_failures =
                                unconditional_region_failures.saturating_add(1);
                            if ec2_is_ssm_agent_based {
                                failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Running EC2 instance {} is not covered by Inspector PACKAGE scanning (EC2 scan mode is EC2_SSM_AGENT_BASED; enable EC2_HYBRID for automatic discovery of non-SSM instances).",
                                    inst.id
                                )));
                            } else {
                                failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Running EC2 instance {} is not covered by Inspector PACKAGE scanning.",
                                    inst.id
                                )));
                            }
                            continue;
                        };
                        let status_code = row.status_code.as_deref().map(normalize_token);
                        if status_code.as_deref() != Some("active") {
                            let reason = row.status_reason.as_deref().unwrap_or("unknown");
                            unconditional_region_failures =
                                unconditional_region_failures.saturating_add(1);
                            if ec2_is_ssm_agent_based {
                                failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Running EC2 instance {} has Inspector scan status {} ({reason}) under EC2_SSM_AGENT_BASED; enable EC2_HYBRID for automatic non-SSM discovery.",
                                    inst.id,
                                    row.status_code.as_deref().unwrap_or("missing")
                                )));
                            } else {
                                failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Running EC2 instance {} has Inspector scan status {} ({reason}).",
                                    inst.id,
                                    row.status_code.as_deref().unwrap_or("missing")
                                )));
                            }
                            continue;
                        }
                        let Some(last_scan) = row.last_scanned_at else {
                            unproven.push(format!(
                                "Running EC2 instance {} is ACTIVE in Inspector but omitted lastScannedAt.",
                                inst.id
                            ));
                            continue;
                        };
                        if inst.public_ip {
                            match exceeds_hours_checked(now, last_scan, DAILY_SCAN_INTERVAL_HOURS) {
                                Some(true) => {
                                    unconditional_region_failures =
                                        unconditional_region_failures.saturating_add(1);
                                    failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                        "Internet-facing EC2 instance {} has not been scanned within {DAILY_SCAN_INTERVAL_HOURS} hours.",
                                        inst.id
                                    )));
                                }
                                Some(false) => {}
                                None => unproven.push(format!(
                                    "Internet-facing EC2 instance {} reported a future or invalid lastScannedAt timestamp.",
                                    inst.id
                                )),
                            }
                        } else {
                            match exceeds_days_checked(
                                now,
                                last_scan,
                                FORTNIGHTLY_SCAN_INTERVAL_DAYS,
                            ) {
                                Some(true) => {
                                    unconditional_region_failures =
                                        unconditional_region_failures.saturating_add(1);
                                    failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                        "Internal EC2 instance {} has not been scanned within {FORTNIGHTLY_SCAN_INTERVAL_DAYS} days.",
                                        inst.id
                                    )));
                                }
                                Some(false) => {}
                                None => unproven.push(format!(
                                    "Internal EC2 instance {} reported a future or invalid lastScannedAt timestamp.",
                                    inst.id
                                )),
                            }
                        }
                    }
                }
            }
        }

        let mut scan_types_off = inspector_scan_types_off(status, ec2_unscanned);
        if !ec2_unscanned && inspector_scans_nothing(status) {
            scan_types_off.clear();
            unproven.push(NOTHING_SCANNED.to_owned());
        }

        inputs.unconditional_failures = inputs
            .unconditional_failures
            .saturating_add(unconditional_region_failures);
        inputs.unproven = inputs.unproven.saturating_add(unproven.len());
        if !gaps.is_empty() {
            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
        }

        let servers = ec2_res.as_ref().map_or(0, |list| {
            list.iter().filter(|server| server.judged()).count()
        });
        judged = judged
            .saturating_add(servers)
            .saturating_add(online_checked);
        let base_pass = if ec2_checked == 0 && online_checked == 0 {
            format!(
                "Inspector is enabled; no {others}running EC2 instances or covered ECR/Lambda resources."
            )
        } else {
            format!(
                "Inspector is enabled; {} and {} actively scanned within cadence.",
                counted(ec2_checked, "running EC2 instance"),
                counted(online_checked, "online service resource"),
            )
        };
        let verdict = if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
            let passes = match ec2_mode_summary {
                Some(mode_note) => format!("{base_pass} {mode_note}"),
                None => base_pass,
            };
            RegionVerdict::Pass(passes)
        } else {
            if let Some(mode_note) = ec2_mode_summary
                && !(ec2_is_ssm_agent_based && require_hybrid)
            {
                info.push(mode_note);
            }
            if info.is_empty() {
                RegionVerdict::Findings {
                    failures,
                    unproven,
                    read: true,
                    gaps,
                }
            } else {
                RegionVerdict::Detailed {
                    failures,
                    unproven,
                    read: true,
                    gaps,
                    info,
                }
            }
        };
        verdicts.push((
            region.clone(),
            name_scan_types_off(verdict, &scan_types_off),
        ));
    }
    let mut eval = regional(
        "Amazon Inspector scanning coverage",
        "Amazon Inspector v2 BatchGetAccountStatus, ListCoverage, GetConfiguration and EC2 DescribeInstances",
        verdicts,
    );
    inputs.nothing_left = source
        .left_out()
        .nothing_left(rules::INSPECTOR_SCANNING_COVERAGE, judged);
    eval.outcome = inspector_scanning_coverage_outcome(&inputs, settings);
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

fn entry_field<'a>(entry: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn classify_prohibited_windows_feature(normalized_name: &str) -> Option<&'static str> {
    if WINDOWS_POWERSHELL_V2_FEATURES.contains(&normalized_name) {
        Some("Windows PowerShell 2.0 (ISM-1621)")
    } else if WINDOWS_IE11_FEATURES.contains(&normalized_name)
        || normalized_name.contains("internet explorer 11")
    {
        Some("Internet Explorer 11 (ISM-1654)")
    } else if WINDOWS_DOTNET35_FEATURES.contains(&normalized_name) {
        Some(".NET Framework 3.5 (ISM-1655)")
    } else {
        None
    }
}

/// #4 `aws-ssm-windows-feature-inventory` (`ISM-1621`, `ISM-1654`, `ISM-1655`).
pub(crate) async fn ssm_windows_feature_inventory<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    managed_by_region: &RegionalManaged,
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(managed_by_region.len());
    for ((region, managed_res), (_, ec2_res)) in managed_by_region.iter().zip(ec2_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;

        let managed = match managed_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(SSM_INSTANCES_CALL, *error));
                None
            }
        };
        let ec2 = match ec2_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
        };
        if let (Some(ec2_list), Some(managed_list)) = (ec2, managed) {
            let managed_ids: BTreeSet<String> = managed_list
                .iter()
                .map(|m| normalize_token(&m.id))
                .collect();
            for inst in ec2_list.iter().filter(|i| i.judged() && i.is_windows) {
                if !managed_ids.contains(&normalize_token(&inst.id)) {
                    unproven.push(format!(
                        "Running Windows EC2 instance {} is not enrolled in Systems Manager.",
                        inst.id
                    ));
                }
            }
        }
        let non_running_ec2 = non_running_ec2_ids(ec2.map(Vec::as_slice));
        let mut checked_windows: usize = 0;
        if let Some(managed_list) = managed {
            // A server whose platform is not stated may run Windows.
            for inst in managed_list.iter().filter(|m| {
                !non_running_ec2.contains(&normalize_token(&m.id))
                    && m.platform_type
                        .as_deref()
                        .is_none_or(|platform| platform.trim().is_empty())
            }) {
                unproven.push(format!(
                    "Managed instance {} omitted PlatformType.",
                    inst.id
                ));
            }
            for inst in managed_list.iter().filter(|m| {
                !non_running_ec2.contains(&normalize_token(&m.id))
                    && m.platform_type
                        .as_deref()
                        .is_some_and(|p| normalize_token(p) == "windows")
            }) {
                let Some(next) = checked_windows.checked_add(1) else {
                    unproven.push("Windows instance count overflowed.".to_owned());
                    break;
                };
                checked_windows = next;
                if inst
                    .ping_status
                    .as_deref()
                    .is_none_or(|s| normalize_token(s) != "online")
                {
                    unproven.push(format!(
                        "Windows managed instance {} has PingStatus {} instead of Online.",
                        inst.id,
                        inst.ping_status.as_deref().unwrap_or("missing")
                    ));
                    continue;
                }
                let roles_res = by(
                    deadline,
                    all_pages(|token| {
                        source.inventory_entries(region, &inst.id, "AWS:WindowsRole", token)
                    }),
                )
                .await;
                let apps_res = by(
                    deadline,
                    all_pages(|token| {
                        source.inventory_entries(region, &inst.id, "AWS:Application", token)
                    }),
                )
                .await;
                let roles = match roles_res {
                    Ok(entries) => Some(entries),
                    Err(error) => {
                        gaps.push(Gap::call_for(
                            SSM_INVENTORY_CALL,
                            &format!("{} (AWS:WindowsRole)", inst.id),
                            error,
                        ));
                        None
                    }
                };
                let apps = match apps_res {
                    Ok(entries) => Some(entries),
                    Err(error) => {
                        gaps.push(Gap::call_for(
                            SSM_INVENTORY_CALL,
                            &format!("{} (AWS:Application)", inst.id),
                            error,
                        ));
                        None
                    }
                };
                // PowerShell 2.0 and .NET Framework 3.5 are looked for among the roles only, so a
                // server without them proves nothing, whatever its application list holds.
                if roles.as_ref().is_some_and(Vec::is_empty) {
                    unproven.push(format!(
                        "Windows managed instance {} has no SSM WindowsRole inventory collected.",
                        inst.id
                    ));
                }
                // Internet Explorer 11 is looked for among the applications only.
                if apps.as_ref().is_some_and(Vec::is_empty) {
                    unproven.push(format!(
                        "Windows managed instance {} has no SSM Application inventory collected.",
                        inst.id
                    ));
                }
                if let Some(role_entries) = roles {
                    for entry in &role_entries {
                        let Some(name_raw) = entry_field(entry, "Name") else {
                            continue;
                        };
                        let name_norm = normalize_token(name_raw);
                        if let Some(label) = classify_prohibited_windows_feature(&name_norm) {
                            match entry_field(entry, "Installed").map(normalize_token).as_deref() {
                                Some("true") => failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Windows server {} has {label} installed ({name_raw}).",
                                    inst.id
                                ))),
                                Some("false") => {}
                                _ => unproven.push(format!(
                                    "Windows server {} reported an unreadable Installed flag for {name_raw}.",
                                    inst.id
                                )),
                            }
                        }
                    }
                }
                if let Some(app_entries) = apps {
                    for entry in &app_entries {
                        let Some(name_raw) = entry_field(entry, "Name") else {
                            continue;
                        };
                        let name_norm = normalize_token(name_raw);
                        if WINDOWS_IE11_FEATURES.contains(&name_norm.as_str())
                            || name_norm.contains("internet explorer 11")
                        {
                            failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                "Windows server {} lists Internet Explorer 11 in AWS:Application ({name_raw}).",
                                inst.id
                            )));
                        }
                    }
                }
            }
        }
        let passes = if checked_windows == 0 {
            format!(
                "No {}Windows instances in this Region.",
                other(ec2.map(Vec::as_slice))
            )
        } else {
            format!(
                "{} checked; PowerShell 2.0, Internet Explorer 11, and .NET Framework 3.5 are disabled or absent.",
                counted(checked_windows, "Windows server")
            )
        };
        verdicts.push((
            region.clone(),
            super::empty_or(
                settle_region(failures, unproven, gaps, read_any, passes),
                checked_windows == 0,
            ),
        ));
    }
    regional(
        "SSM Windows legacy feature inventory",
        "AWS Systems Manager DescribeInstanceInformation, ListInventoryEntries and EC2 DescribeInstances",
        verdicts,
    )
}

/// #5 `aws-ssm-app-control-compliance` (`ISM-1490`, `ISM-1656`).
pub(crate) async fn ssm_app_control_compliance<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    managed_by_region: &RegionalManaged,
    ssm_associations: &mut RegionalSsmAssociationsCache,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let compliance_type_setting = settings.label(APP_CONTROL_COMPLIANCE_TYPE.key);
    let association_setting = settings.label(APP_CONTROL_ASSOCIATION.key);
    let compliance_type_param = compliance_type_setting
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let association_param = association_setting
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if compliance_type_param.is_none() && association_param.is_none() {
        return Evaluation::account(
            Outcome::InsufficientEvidence,
            vec![fact(
                "app-control-config",
                "SSM application control configuration",
                format!(
                    "Neither {} nor {} is configured; configure at least one on this test's Settings page because AWS has no built-in OS application control compliance type.",
                    APP_CONTROL_COMPLIANCE_TYPE.key, APP_CONTROL_ASSOCIATION.key
                ),
                "Test settings",
            )],
        )
        .setting_not_set(
            false,
            [APP_CONTROL_COMPLIANCE_TYPE.key, APP_CONTROL_ASSOCIATION.key],
        )
        .with_judging(
            settings.clone(),
            to_judged_value(SsmAppControlInputs::default()),
        );
    }
    let compliance_type = compliance_type_param.unwrap_or("Association");
    let expected_type = normalize_token(compliance_type);
    let is_association_type = expected_type == "association";
    if is_association_type && association_param.is_none() {
        return Evaluation::account(
            Outcome::InsufficientEvidence,
            vec![fact(
                "app-control-config",
                "SSM application control configuration",
                format!(
                    "{} is set to Association without {}; configure {} on this test's Settings page to isolate application control items from unrelated State Manager associations.",
                    APP_CONTROL_COMPLIANCE_TYPE.key,
                    APP_CONTROL_ASSOCIATION.key,
                    APP_CONTROL_ASSOCIATION.key
                ),
                "Test settings",
            )],
        )
        .setting_not_set(false, [APP_CONTROL_ASSOCIATION.key])
        .with_judging(
            settings.clone(),
            to_judged_value(SsmAppControlInputs::default()),
        );
    }

    let region_count = managed_by_region.len().min(ec2_by_region.len());
    let mut inputs = SsmAppControlInputs {
        queried_compliance_type: Some(compliance_type.to_owned()),
        queried_association: association_param.map(str::to_owned),
        region_count,
        regions_with_gaps: 0,
        unenrolled_or_offline_servers: 0,
        association_failures: 0,
        association_unproven: 0,
        server_failures: 0,
        server_unproven: 0,
        no_servers: false,
    };

    let mut judged: usize = 0;
    let mut verdicts = Vec::with_capacity(region_count);
    for ((region, managed_res), (_, ec2_res)) in managed_by_region.iter().zip(ec2_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;

        let managed = match managed_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(SSM_INSTANCES_CALL, *error));
                None
            }
        };
        let ec2 = match ec2_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
        };
        let running_ec2: Vec<&Ec2Instance> = ec2
            .map(|list| list.iter().filter(|i| i.judged()).collect())
            .unwrap_or_default();
        // The association has to exist for a server left out too.
        let any_running = ec2.is_some_and(|list| list.iter().any(|i| i.running));
        let non_running_ec2 = non_running_ec2_ids(ec2.map(Vec::as_slice));
        if let (Some(managed_list), Some(_)) = (managed, ec2) {
            let managed_ids: BTreeSet<String> = managed_list
                .iter()
                .map(|m| normalize_token(&m.id))
                .collect();
            for inst in &running_ec2 {
                if !managed_ids.contains(&normalize_token(&inst.id)) {
                    inputs.unenrolled_or_offline_servers =
                        inputs.unenrolled_or_offline_servers.saturating_add(1);
                    unproven.push(format!(
                        "Running EC2 instance {} is not enrolled in Systems Manager.",
                        inst.id
                    ));
                }
            }
        }
        let active_managed: Vec<&ManagedInstance> = managed
            .map(|list| {
                list.iter()
                    .filter(|inst| !non_running_ec2.contains(&normalize_token(&inst.id)))
                    .collect()
            })
            .unwrap_or_default();
        let mut online_servers: Vec<&ManagedInstance> = Vec::new();
        for inst in &active_managed {
            if inst
                .ping_status
                .as_deref()
                .is_some_and(|s| normalize_token(s) == "online")
            {
                online_servers.push(*inst);
            } else {
                inputs.unenrolled_or_offline_servers =
                    inputs.unenrolled_or_offline_servers.saturating_add(1);
                unproven.push(format!(
                    "Managed instance {} is not Online in Systems Manager ({}).",
                    inst.id,
                    inst.ping_status.as_deref().unwrap_or("missing")
                ));
            }
        }

        judged = judged
            .saturating_add(running_ec2.len())
            .saturating_add(active_managed.len());
        let no_server = running_ec2.is_empty() && managed.is_some() && active_managed.is_empty();
        let empty = format!(
            "No {}EC2 or SSM-managed servers in this Region.",
            other(ec2.map(Vec::as_slice))
        );
        if no_server && !any_running && gaps.is_empty() {
            verdicts.push((region.clone(), RegionVerdict::Empty(empty)));
            continue;
        }

        let mut matched_association_ids: Option<BTreeSet<String>> = None;
        if let Some(expected_assoc) = association_param {
            let expected_norm = normalize_token(expected_assoc);
            let matching_ids: Option<Vec<String>> =
                match cached_ssm_associations(source, ssm_associations, region, deadline).await {
                    Ok(assocs) => {
                        read_any = true;
                        Some(
                            assocs
                                .iter()
                                .filter(|a| normalize_token(&a.name) == expected_norm)
                                .map(|a| a.id.clone())
                                .collect(),
                        )
                    }
                    Err(error) => {
                        gaps.push(Gap::call(SSM_ASSOCIATIONS_CALL, *error));
                        None
                    }
                };
            if let Some(matching_ids) = matching_ids {
                matched_association_ids =
                    Some(matching_ids.iter().map(|id| normalize_token(id)).collect());
                if matching_ids.is_empty() {
                    inputs.association_failures = inputs.association_failures.saturating_add(1);
                    failures.push(Failure::from(format!(
                        "No SSM State Manager association named {expected_assoc} exists in this Region."
                    )));
                } else {
                    for id in &matching_ids {
                        match by(deadline, source.describe_ssm_association(region, id)).await {
                            Ok(detail) => match detail
                                .overview_status
                                .as_deref()
                                .map(normalize_token)
                                .as_deref()
                            {
                                Some("success") => {}
                                Some("failed") => {
                                    inputs.association_failures =
                                        inputs.association_failures.saturating_add(1);
                                    failures.push(Failure::regional("ssm-association", region, &detail.id, format!(
                                        "SSM association {} ({}) reports overview status Failed.",
                                        detail.name, detail.id
                                    )));
                                }
                                Some(other) => {
                                    inputs.association_unproven =
                                        inputs.association_unproven.saturating_add(1);
                                    unproven.push(format!(
                                        "SSM association {} ({}) reports overview status {other}.",
                                        detail.name, detail.id
                                    ));
                                }
                                None => {
                                    inputs.association_unproven =
                                        inputs.association_unproven.saturating_add(1);
                                    unproven.push(format!(
                                        "SSM association {} ({}) omitted overview status.",
                                        detail.name, detail.id
                                    ));
                                }
                            },
                            Err(error) => {
                                gaps.push(Gap::call_for(SSM_DESCRIBE_ASSOC_CALL, id, error));
                            }
                        }
                    }
                }
            }
        }

        if !(is_association_type && matched_association_ids.is_none()) {
            match by(
                deadline,
                all_pages(|token| source.compliance_items(region, compliance_type, token)),
            )
            .await
            {
                Ok(items) => {
                    read_any = true;
                    let mut by_instance: BTreeMap<String, Vec<&str>> = BTreeMap::new();
                    let mut missing_id_servers: BTreeSet<String> = BTreeSet::new();
                    for item in &items {
                        if normalize_token(&item.compliance_type) != expected_type {
                            continue;
                        }
                        if is_association_type {
                            let Some(allowed_ids) = &matched_association_ids else {
                                continue;
                            };
                            match item.id.as_deref().map(normalize_token) {
                                Some(ref id) if !id.is_empty() => {
                                    if !allowed_ids.contains(id) {
                                        continue;
                                    }
                                }
                                _ => {
                                    missing_id_servers.insert(normalize_token(&item.resource_id));
                                    continue;
                                }
                            }
                        }
                        by_instance
                            .entry(normalize_token(&item.resource_id))
                            .or_default()
                            .push(item.status.as_deref().unwrap_or(""));
                    }
                    let label = if is_association_type {
                        association_param.unwrap_or(compliance_type)
                    } else {
                        compliance_type
                    };
                    for server in &online_servers {
                        let server_key = normalize_token(&server.id);
                        let Some(statuses) = by_instance.get(&server_key) else {
                            if missing_id_servers.contains(&server_key) {
                                inputs.server_unproven = inputs.server_unproven.saturating_add(1);
                                unproven.push(format!(
                                    "Managed server {} returned an Association compliance item without an AssociationId; cannot prove compliance for {label}.",
                                    server.id
                                ));
                            } else {
                                inputs.server_failures = inputs.server_failures.saturating_add(1);
                                failures.push(Failure::regional(
                                    "managed-server",
                                    region,
                                    &server.id,
                                    format!(
                                        "Managed server {} has no SSM compliance item for {label}.",
                                        server.id
                                    ),
                                ));
                            }
                            continue;
                        };
                        let mut saw_non_compliant = false;
                        let mut saw_unknown = false;
                        for raw in statuses {
                            match normalize_token(raw).as_str() {
                                "compliant" => {}
                                "non_compliant" => saw_non_compliant = true,
                                _ => saw_unknown = true,
                            }
                        }
                        if saw_non_compliant {
                            inputs.server_failures = inputs.server_failures.saturating_add(1);
                            failures.push(Failure::regional(
                                "managed-server",
                                region,
                                &server.id,
                                format!(
                                    "Managed server {} reports NON_COMPLIANT for {label}.",
                                    server.id
                                ),
                            ));
                        } else if saw_unknown {
                            inputs.server_unproven = inputs.server_unproven.saturating_add(1);
                            unproven.push(format!(
                                "Managed server {} reported an undocumented compliance status for {label}.",
                                server.id
                            ));
                        }
                    }
                }
                Err(error) => gaps.push(Gap::call(SSM_COMPLIANCE_CALL, error)),
            }
        }

        if !gaps.is_empty() {
            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
        }
        let passes = format!(
            "{} verified COMPLIANT for {compliance_type}.",
            counted(online_servers.len(), "SSM-managed server")
        );
        verdicts.push((
            region.clone(),
            super::empty_as(
                settle_region(failures, unproven, gaps, read_any, passes),
                no_server,
                empty,
            ),
        ));
    }
    inputs.no_servers = !verdicts.is_empty()
        && verdicts
            .iter()
            .all(|(_, verdict)| matches!(verdict, RegionVerdict::Empty(_)));
    source
        .left_out()
        .nothing_left(rules::SSM_APP_CONTROL_COMPLIANCE, judged);
    regional(
        "SSM application control compliance",
        "AWS Systems Manager ListComplianceItems, ListAssociations, DescribeAssociation, DescribeInstanceInformation and EC2 DescribeInstances",
        verdicts,
    )
    .with_judging(settings.clone(), to_judged_value(inputs))
}

/// #6 `aws-ssm-os-version-and-eol` (`ISM-1501`).
pub(crate) fn ssm_os_version_and_eol(
    ec2_by_region: &RegionalEc2,
    managed_by_region: &RegionalManaged,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let catalog = lifecycle_catalog::shipped();
    let run_date = finished_at.date_naive();
    let overrides = test_settings::parse_override_entries(settings, SUPPORT_DATE_OVERRIDES.key);
    let empty_overrides = BTreeMap::new();

    let region_count = managed_by_region.len().min(ec2_by_region.len());
    let mut regions_with_gaps: usize = 0;
    let mut unenrolled_or_offline_servers: usize = 0;
    let mut missing_os_fields: usize = 0;
    let mut observed_by_os: BTreeMap<(String, String), RecordedSsmOs> = BTreeMap::new();

    let mut verdicts = Vec::with_capacity(region_count);
    for ((region, managed_res), (_, ec2_res)) in managed_by_region.iter().zip(ec2_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut info = Vec::new();
        let mut read_any = false;

        let managed = match managed_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(SSM_INSTANCES_CALL, *error));
                None
            }
        };
        let ec2 = match ec2_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
        };
        if let (Some(ec2_list), Some(managed_list)) = (ec2, managed) {
            let managed_ids: BTreeSet<String> = managed_list
                .iter()
                .map(|m| normalize_token(&m.id))
                .collect();
            for inst in ec2_list.iter().filter(|i| i.judged()) {
                if !managed_ids.contains(&normalize_token(&inst.id)) {
                    unenrolled_or_offline_servers = unenrolled_or_offline_servers.saturating_add(1);
                    unproven.push(format!(
                        "Running EC2 instance {} is not enrolled in Systems Manager.",
                        inst.id
                    ));
                }
            }
        }
        let non_running_ec2 = non_running_ec2_ids(ec2.map(Vec::as_slice));
        let mut checked: usize = 0;
        if let Some(managed_list) = managed {
            for inst in managed_list {
                if non_running_ec2.contains(&normalize_token(&inst.id)) {
                    continue;
                }
                let Some(next) = checked.checked_add(1) else {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push("Managed instance count overflowed.".to_owned());
                    break;
                };
                checked = next;
                if inst
                    .ping_status
                    .as_deref()
                    .is_none_or(|s| normalize_token(s) != "online")
                {
                    unenrolled_or_offline_servers = unenrolled_or_offline_servers.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} has PingStatus {} instead of Online.",
                        inst.id,
                        inst.ping_status.as_deref().unwrap_or("missing")
                    ));
                    continue;
                }
                let (Some(name), Some(version)) = (
                    inst.platform_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    inst.platform_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) else {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} omitted PlatformName or PlatformVersion.",
                        inst.id
                    ));
                    continue;
                };
                let norm_platform = lifecycle_catalog::normalize_identifier(name);
                let norm_version = lifecycle_catalog::normalize_identifier(version);
                if norm_platform.is_empty() || norm_version.is_empty() {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} reported blank PlatformName or PlatformVersion.",
                        inst.id
                    ));
                    continue;
                }

                // Snapshot the shipped catalog lookup independently of workspace overrides so
                // offline replay re-applies `support_date_overrides` and `finished_at` against
                // the exact catalog entry present when this check ran.
                let catalog_decision =
                    catalog.evaluate_aws_ssm(name, version, run_date, &empty_overrides);
                let (entry_id, catalog_end_of_support_date, no_published_end_date) =
                    match catalog_decision.provenance {
                        DecisionProvenance::LifecycleCatalog {
                            entry_id,
                            end_of_support_date,
                            ..
                        } => (
                            Some(entry_id),
                            end_of_support_date,
                            end_of_support_date.is_none(),
                        ),
                        DecisionProvenance::Unmapped { .. }
                        | DecisionProvenance::WorkspaceOverride { .. } => (None, None, false),
                    };
                observed_by_os
                    .entry((norm_platform.clone(), norm_version.clone()))
                    .and_modify(|entry| {
                        entry.server_count = entry.server_count.saturating_add(1);
                    })
                    .or_insert_with(|| RecordedSsmOs {
                        platform: norm_platform,
                        version: norm_version,
                        server_count: 1,
                        entry_id,
                        catalog_end_of_support_date,
                        no_published_end_date,
                    });

                let decision = catalog.evaluate_aws_ssm(name, version, run_date, &overrides);
                let provenance = decision.provenance_summary();
                match decision.status {
                    SupportStatus::Supported => {
                        info.push(format!(
                            "Managed server {} runs supported OS {name} {version} ({provenance}).",
                            inst.id
                        ));
                    }
                    SupportStatus::Unsupported => {
                        failures.push(Failure::regional("managed-server", region, &inst.id, format!(
                            "Managed server {} runs unsupported or end-of-life OS {name} {version} ({provenance}).",
                            inst.id
                        )));
                    }
                    SupportStatus::NoPublishedEndDate => {
                        unproven.push(format!(
                            "Managed server {} runs OS {name} {version} with no published end-of-support date ({provenance}); add an override under {} on this test's Settings page once vendor support dates are established.",
                            inst.id, SUPPORT_DATE_OVERRIDES.key
                        ));
                    }
                    SupportStatus::Unknown => {
                        unproven.push(format!(
                            "Managed server {} runs OS {name} {version}, which is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                            inst.id, SUPPORT_DATE_OVERRIDES.key
                        ));
                    }
                }
            }
        }
        if !gaps.is_empty() {
            regions_with_gaps = regions_with_gaps.saturating_add(1);
        }
        let verdict = if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
            if info.is_empty() {
                RegionVerdict::Empty(format!(
                    "No {}running EC2 or SSM-managed servers in this Region.",
                    other(ec2.map(Vec::as_slice))
                ))
            } else {
                RegionVerdict::Detailed {
                    failures,
                    unproven,
                    gaps,
                    read: read_any,
                    info,
                }
            }
        } else if info.is_empty() {
            RegionVerdict::Findings {
                failures,
                unproven,
                read: read_any,
                gaps,
            }
        } else {
            RegionVerdict::Detailed {
                failures,
                unproven,
                read: read_any,
                gaps,
                info,
            }
        };
        verdicts.push((region.clone(), verdict));
    }

    let no_servers = !verdicts.is_empty()
        && verdicts
            .iter()
            .all(|(_, verdict)| matches!(verdict, RegionVerdict::Empty(_)));
    let inputs = SsmOsEolInputs {
        catalog_version: catalog.catalog_version.clone(),
        no_servers,
        region_count,
        regions_with_gaps,
        unenrolled_or_offline_servers,
        missing_os_fields,
        observed_os: observed_by_os.into_values().collect(),
    };
    regional(
        "SSM operating system version and support",
        "AWS Systems Manager DescribeInstanceInformation, EC2 DescribeInstances and shipped OS lifecycle catalog",
        verdicts,
    )
    .with_judging(settings.clone(), to_judged_value(inputs))
}

/// #6b `aws-ssm-os-release-currency` (`ISM-1407`, ML3 N / N-1 OS release currency).
pub(crate) fn ssm_os_release_currency(
    ec2_by_region: &RegionalEc2,
    managed_by_region: &RegionalManaged,
    settings: &Settings,
) -> Evaluation {
    let catalog = lifecycle_catalog::shipped();
    let overrides =
        test_settings::parse_currency_override_entries(settings, RELEASE_CURRENCY_OVERRIDES.key);
    let empty_overrides = BTreeMap::new();

    let region_count = managed_by_region.len().min(ec2_by_region.len());
    let mut regions_with_gaps: usize = 0;
    let mut unenrolled_or_offline_servers: usize = 0;
    let mut missing_os_fields: usize = 0;
    let mut observed_by_os: BTreeMap<(String, String), RecordedSsmOsCurrency> = BTreeMap::new();

    let mut verdicts = Vec::with_capacity(region_count);
    for ((region, managed_res), (_, ec2_res)) in managed_by_region.iter().zip(ec2_by_region.iter())
    {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut info = Vec::new();
        let mut read_any = false;

        let managed = match managed_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(SSM_INSTANCES_CALL, *error));
                None
            }
        };
        let ec2 = match ec2_res {
            Ok(list) => {
                read_any = true;
                Some(list)
            }
            Err(error) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
        };
        if let (Some(ec2_list), Some(managed_list)) = (ec2, managed) {
            let managed_ids: BTreeSet<String> = managed_list
                .iter()
                .map(|m| normalize_token(&m.id))
                .collect();
            for inst in ec2_list.iter().filter(|i| i.judged()) {
                if !managed_ids.contains(&normalize_token(&inst.id)) {
                    unenrolled_or_offline_servers = unenrolled_or_offline_servers.saturating_add(1);
                    unproven.push(format!(
                        "Running EC2 instance {} is not enrolled in Systems Manager.",
                        inst.id
                    ));
                }
            }
        }
        let non_running_ec2 = non_running_ec2_ids(ec2.map(Vec::as_slice));
        let mut checked: usize = 0;
        if let Some(managed_list) = managed {
            for inst in managed_list {
                if non_running_ec2.contains(&normalize_token(&inst.id)) {
                    continue;
                }
                let Some(next) = checked.checked_add(1) else {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push("Managed instance count overflowed.".to_owned());
                    break;
                };
                checked = next;
                if inst
                    .ping_status
                    .as_deref()
                    .is_none_or(|s| normalize_token(s) != "online")
                {
                    unenrolled_or_offline_servers = unenrolled_or_offline_servers.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} has PingStatus {} instead of Online.",
                        inst.id,
                        inst.ping_status.as_deref().unwrap_or("missing")
                    ));
                    continue;
                }
                let (Some(name), Some(version)) = (
                    inst.platform_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    inst.platform_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) else {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} omitted PlatformName or PlatformVersion.",
                        inst.id
                    ));
                    continue;
                };
                let norm_platform = lifecycle_catalog::normalize_identifier(name);
                let norm_version = lifecycle_catalog::normalize_identifier(version);
                if norm_platform.is_empty() || norm_version.is_empty() {
                    missing_os_fields = missing_os_fields.saturating_add(1);
                    unproven.push(format!(
                        "Managed instance {} reported blank PlatformName or PlatformVersion.",
                        inst.id
                    ));
                    continue;
                }

                let catalog_decision =
                    catalog.evaluate_aws_ssm_currency(name, version, &empty_overrides);
                let (entry_id, catalog_release_currency, no_published_currency_rule) =
                    match catalog_decision.provenance {
                        CurrencyProvenance::LifecycleCatalog {
                            entry_id,
                            release_currency,
                            ..
                        } => (Some(entry_id), release_currency, release_currency.is_none()),
                        CurrencyProvenance::Unmapped { .. }
                        | CurrencyProvenance::WorkspaceOverride { .. } => (None, None, false),
                    };
                observed_by_os
                    .entry((norm_platform.clone(), norm_version.clone()))
                    .and_modify(|entry| {
                        entry.server_count = entry.server_count.saturating_add(1);
                    })
                    .or_insert_with(|| RecordedSsmOsCurrency {
                        platform: norm_platform,
                        version: norm_version,
                        server_count: 1,
                        entry_id,
                        catalog_release_currency,
                        no_published_currency_rule,
                    });

                let decision = catalog.evaluate_aws_ssm_currency(name, version, &overrides);
                let provenance = decision.provenance_summary();
                match decision.status {
                    CurrencyStatus::Current => {
                        info.push(format!(
                            "Managed server {} runs latest or previous OS release {name} {version} ({provenance}).",
                            inst.id
                        ));
                    }
                    CurrencyStatus::Outdated => {
                        failures.push(Failure::regional("managed-server", region, &inst.id, format!(
                            "Managed server {} runs older OS release {name} {version} outside latest or previous (N / N-1) releases ({provenance}).",
                            inst.id
                        )));
                    }
                    CurrencyStatus::NoPublishedCurrencyRule => {
                        unproven.push(format!(
                            "Managed server {} runs OS {name} {version} with no discrete N / N-1 release rule ({provenance}); add an override under {} on this test's Settings page if applicable.",
                            inst.id, RELEASE_CURRENCY_OVERRIDES.key
                        ));
                    }
                    CurrencyStatus::Unknown => {
                        unproven.push(format!(
                            "Managed server {} runs OS {name} {version}, which is not mapped in the lifecycle catalog ({provenance}); add an override under {} on this test's Settings page.",
                            inst.id, RELEASE_CURRENCY_OVERRIDES.key
                        ));
                    }
                }
            }
        }
        if !gaps.is_empty() {
            regions_with_gaps = regions_with_gaps.saturating_add(1);
        }
        let verdict = if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
            if info.is_empty() {
                RegionVerdict::Empty(format!(
                    "No {}running EC2 or SSM-managed servers in this Region.",
                    other(ec2.map(Vec::as_slice))
                ))
            } else {
                RegionVerdict::Detailed {
                    failures,
                    unproven,
                    gaps,
                    read: read_any,
                    info,
                }
            }
        } else if info.is_empty() {
            RegionVerdict::Findings {
                failures,
                unproven,
                read: read_any,
                gaps,
            }
        } else {
            RegionVerdict::Detailed {
                failures,
                unproven,
                read: read_any,
                gaps,
                info,
            }
        };
        verdicts.push((region.clone(), verdict));
    }

    let no_servers = !verdicts.is_empty()
        && verdicts
            .iter()
            .all(|(_, verdict)| matches!(verdict, RegionVerdict::Empty(_)));
    let inputs = SsmOsCurrencyInputs {
        catalog_version: catalog.catalog_version.clone(),
        no_servers,
        region_count,
        regions_with_gaps,
        unenrolled_or_offline_servers,
        missing_os_fields,
        observed_os: observed_by_os.into_values().collect(),
    };
    regional(
        "SSM operating system release currency",
        "AWS Systems Manager DescribeInstanceInformation, EC2 DescribeInstances and shipped OS lifecycle catalog",
        verdicts,
    )
    .with_judging(settings.clone(), to_judged_value(inputs))
}

#[derive(Default)]
struct AgentAppControlConfig {
    log_groups: BTreeSet<String>,
    failures: Vec<String>,
}

/// Inspects a CloudWatch Agent JSON configuration for Windows CodeIntegrity/AppLocker channels
/// (requiring INFORMATION allowed events plus WARNING/ERROR blocked events) or Linux
/// fapolicyd/auditd log files.
fn inspect_cloudwatch_agent_config(raw: &str) -> Result<AgentAppControlConfig, ()> {
    let doc: Value = serde_json::from_str(raw).map_err(|_| ())?;
    let collected = doc.get("logs").and_then(|l| l.get("logs_collected"));
    let mut out = AgentAppControlConfig::default();
    let mut matched_channel = false;

    if let Some(list) = collected
        .and_then(|c| c.get("windows_events"))
        .and_then(|w| w.get("collect_list"))
        .and_then(Value::as_array)
    {
        for entry in list {
            let Some(name) = entry.get("event_name").and_then(Value::as_str) else {
                continue;
            };
            let norm = normalize_token(name);
            if !WINDOWS_APP_CONTROL_CHANNELS.contains(&norm.as_str()) {
                continue;
            }
            matched_channel = true;
            let levels: BTreeSet<String> = entry
                .get("event_levels")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(normalize_token)
                        .collect()
                })
                .unwrap_or_default();
            let has_allowed = levels.contains("information");
            let has_blocked = levels.contains("warning") || levels.contains("error");
            if !has_allowed {
                out.failures.push(format!(
                    "CloudWatch Agent Windows channel {name} excludes INFORMATION-level allowed events."
                ));
            }
            if !has_blocked {
                out.failures.push(format!(
                    "CloudWatch Agent Windows channel {name} excludes WARNING/ERROR blocked events."
                ));
            }
            match entry
                .get("log_group_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|g| !g.is_empty())
            {
                Some(group) => {
                    out.log_groups.insert(group.to_owned());
                }
                None => out.failures.push(format!(
                    "CloudWatch Agent Windows channel {name} omits log_group_name."
                )),
            }
        }
    }

    if let Some(list) = collected
        .and_then(|c| c.get("files"))
        .and_then(|f| f.get("collect_list"))
        .and_then(Value::as_array)
    {
        for entry in list {
            let Some(path) = entry.get("file_path").and_then(Value::as_str) else {
                continue;
            };
            let norm = normalize_token(path);
            if !LINUX_APP_CONTROL_LOG_MARKERS
                .iter()
                .any(|marker| norm.contains(marker))
            {
                continue;
            }
            matched_channel = true;
            match entry
                .get("log_group_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|g| !g.is_empty())
            {
                Some(group) => {
                    out.log_groups.insert(group.to_owned());
                }
                None => out.failures.push(format!(
                    "CloudWatch Agent file collector {path} omits log_group_name."
                )),
            }
        }
    }

    if !matched_channel {
        out.failures.push(
            "CloudWatch Agent configuration omits Windows CodeIntegrity/AppLocker and Linux fapolicyd/auditd log channels."
                .to_owned(),
        );
    }
    Ok(out)
}

/// Extracts the distinct CloudWatch Logs group names referenced by the Windows CodeIntegrity /
/// AppLocker or Linux fapolicyd / auditd entries of a CloudWatch Agent JSON configuration.
/// Returns `None` when `raw` is not valid JSON.
pub(crate) fn cloudwatch_app_control_log_groups(raw: &str) -> Option<BTreeSet<String>> {
    inspect_cloudwatch_agent_config(raw)
        .ok()
        .map(|parsed| parsed.log_groups)
}

/// Computes the CloudWatch Logs `FilterLogEvents` `startTime` (Unix epoch milliseconds) for a
/// lookback window of `hours` ending at `now`.
///
/// AWS CloudWatch Logs requires `startTime >= 0` (Unix epoch 0); windows reaching before Unix
/// epoch 0 or overflowing `TimeDelta` clamp to `0` so valid large `u32` windows query all
/// retained events without sending negative timestamps.
fn cloudwatch_window_start_ms(now: DateTime<Utc>, hours: u32) -> i64 {
    let Some(delta) = TimeDelta::try_hours(i64::from(hours)) else {
        return 0;
    };
    let Some(start) = now.checked_sub_signed(delta) else {
        return 0;
    };
    start.timestamp_millis().max(0)
}

/// Paginates CloudWatch Logs `FilterLogEvents` through `nextToken` until an event is found or
/// `nextToken` is absent, bounded by the run's deadline with a repeated-token loop guard.
async fn log_group_has_events<S: Source>(
    source: &S,
    region: &str,
    log_group: &str,
    (start_ms, end_ms): (i64, i64),
    deadline: Instant,
) -> Result<bool, CallError> {
    let mut token = None;
    let mut seen = Vec::new();
    loop {
        let page = by(
            deadline,
            source.has_log_events(region, log_group, start_ms, end_ms, token.clone()),
        )
        .await?;
        if page.has_events {
            return Ok(true);
        }
        match page.next {
            None => return Ok(false),
            Some(next) if seen.contains(&next) => return Err(CallError::Unavailable),
            Some(next) => {
                seen.push(next.clone());
                token = Some(next);
            }
        }
    }
}

/// #11 `aws-cloudwatch-app-control-event-logging` (`ISM-1660`).
/// `logs:FilterLogEvents` and `ssm:GetParameter` remain opt-in (Decision #3) so this test
/// reports `insufficient_evidence` (`MissingPermission`) without them.
pub(crate) async fn cloudwatch_app_control_event_logging<S: Source>(
    source: &S,
    regions: &[String],
    log_groups_by_region: Option<&RegionalLogGroups>,
    ssm_associations: &mut RegionalSsmAssociationsCache,
    settings: &Settings,
    deadline: Instant,
) -> Evaluation {
    let param_setting = settings.label(CW_APP_CONTROL_PARAMETER.key);
    let window_hours =
        test_settings::parse_hours_setting(settings, CW_APP_CONTROL_EVENT_WINDOW_HOURS.key);
    let Some(param_name) = param_setting
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let mut facts = vec![fact(
            "cw-app-control-parameter",
            "CloudWatch Agent SSM parameter",
            test_settings::missing_setting_detail(&CW_APP_CONTROL_PARAMETER),
            "Test settings",
        )];
        let mut blocking = vec![CW_APP_CONTROL_PARAMETER.key];
        if window_hours.is_none() {
            facts.push(fact(
                "cw-app-control-event-window",
                "Application control event window",
                test_settings::missing_setting_detail(&CW_APP_CONTROL_EVENT_WINDOW_HOURS),
                "Test settings",
            ));
            blocking.push(CW_APP_CONTROL_EVENT_WINDOW_HOURS.key);
        }
        return Evaluation::account(Outcome::InsufficientEvidence, facts)
            .setting_not_set(false, blocking)
            .with_judging(
                settings.clone(),
                to_judged_value(CloudWatchAppControlInputs::default()),
            );
    };
    let now = source.utc_now();
    let end_ms = now.timestamp_millis().max(0);

    let mut inputs = CloudWatchAppControlInputs {
        queried_parameter: Some(param_name.to_owned()),
        queried_window_hours: window_hours,
        region_count: regions.len(),
        regions_with_gaps: 0,
        failures: 0,
        unproven: 0,
    };
    let lg_map: BTreeMap<&str, &Result<Vec<LogGroup>, CallError>> = log_groups_by_region
        .map(|list| {
            list.iter()
                .map(|(region, res)| (region.as_str(), res))
                .collect()
        })
        .unwrap_or_default();

    let mut verdicts = Vec::with_capacity(regions.len());
    for region in regions {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        let mut read_any = false;

        let agent_cfg = match by(deadline, source.ssm_parameter(region, param_name)).await {
            Ok(Some(raw)) => {
                read_any = true;
                match inspect_cloudwatch_agent_config(&raw) {
                    Ok(parsed) => {
                        failures.extend(parsed.failures.into_iter().map(|text| {
                            Failure::regional("ssm-parameter", region, param_name, text)
                        }));
                        Some(parsed.log_groups)
                    }
                    Err(()) => {
                        gaps.push(Gap::unreadable_for(
                            SSM_PARAMETER_CALL,
                            format!("{SSM_PARAMETER_CALL} returned invalid JSON for {param_name}."),
                        ));
                        None
                    }
                }
            }
            Ok(None) => {
                read_any = true;
                failures.push(Failure::from(format!(
                    "SSM parameter {param_name} does not exist in this Region."
                )));
                None
            }
            Err(error) => {
                gaps.push(Gap::call_for(SSM_PARAMETER_CALL, param_name, error));
                if error == CallError::Denied {
                    unproven.push(format!(
                        "Opt-in permission ssm:GetParameter was denied for {param_name}."
                    ));
                }
                None
            }
        };

        match cached_ssm_associations(source, ssm_associations, region, deadline).await {
            Ok(assocs) => {
                read_any = true;
                let cw_assocs: Vec<_> = assocs
                    .iter()
                    .filter(|a| normalize_token(&a.name) == "amazoncloudwatch-manageagent")
                    .collect();
                if cw_assocs.is_empty() {
                    failures.push(Failure::from(
                        "No AmazonCloudWatch-ManageAgent SSM State Manager association exists."
                            .to_owned(),
                    ));
                } else {
                    for assoc in cw_assocs {
                        match assoc
                            .overview_status
                            .as_deref()
                            .map(normalize_token)
                            .as_deref()
                        {
                            Some("success") => {}
                            Some("failed") => failures.push(Failure::regional("ssm-association", region, &assoc.id, format!(
                                "AmazonCloudWatch-ManageAgent SSM association ({}) reports overview status Failed.",
                                assoc.id
                            ))),
                            Some(other) => unproven.push(format!(
                                "AmazonCloudWatch-ManageAgent SSM association ({}) reports overview status {other}.",
                                assoc.id
                            )),
                            None => unproven.push(format!(
                                "AmazonCloudWatch-ManageAgent SSM association ({}) omitted overview status.",
                                assoc.id
                            )),
                        }
                    }
                }
            }
            Err(error) => gaps.push(Gap::call(SSM_ASSOCIATIONS_CALL, *error)),
        }

        let groups_map: Option<BTreeMap<&str, Option<i32>>> =
            match lg_map.get(region.as_str()).copied() {
                Some(Ok(list)) => {
                    read_any = true;
                    Some(
                        list.iter()
                            .map(|g| (g.name.as_str(), g.retention_days))
                            .collect(),
                    )
                }
                Some(Err(error)) => {
                    gaps.push(Gap::call(LOG_GROUPS_CALL, *error));
                    None
                }
                None => {
                    gaps.push(Gap::call(LOG_GROUPS_CALL, CallError::Unavailable));
                    None
                }
            };

        let mut verified_groups: usize = 0;
        if let Some(target_groups) = agent_cfg {
            for group in &target_groups {
                if let Some(map) = &groups_map {
                    match map.get(group.as_str()) {
                        None => {
                            failures.push(Failure::from(format!(
                                "Target CloudWatch log group {group} does not exist."
                            )));
                            continue;
                        }
                        Some(None) => failures.push(Failure::regional("log-group", region, group, format!(
                            "CloudWatch log group {group} has no retention period configured."
                        ))),
                        Some(Some(days)) if *days <= 0 => failures.push(Failure::regional("log-group", region, group, format!(
                            "CloudWatch log group {group} has non-positive retention ({days} days)."
                        ))),
                        Some(Some(_)) => {}
                    }
                }
                if let Some(hours) = window_hours {
                    let window = (cloudwatch_window_start_ms(now, hours), end_ms);
                    match log_group_has_events(source, region, group, window, deadline).await {
                        Ok(true) => {
                            read_any = true;
                            if let Some(next) = verified_groups.checked_add(1) {
                                verified_groups = next;
                            }
                        }
                        Ok(false) => {
                            read_any = true;
                            failures.push(Failure::regional("log-group", region, group, format!(
                                "CloudWatch log group {group} received zero application control events within the last {hours} hours."
                            )));
                        }
                        Err(error) => {
                            gaps.push(Gap::call_for(FILTER_LOG_EVENTS_CALL, group, error));
                            if error == CallError::Denied {
                                unproven.push(format!(
                                    "Opt-in permission logs:FilterLogEvents was denied for {group}."
                                ));
                            }
                        }
                    }
                }
            }
        }
        inputs.failures = inputs.failures.saturating_add(failures.len());
        inputs.unproven = inputs.unproven.saturating_add(unproven.len());
        if !gaps.is_empty() {
            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
        }
        let passes = format!(
            "CloudWatch Agent parameter {param_name} forwards allowed and blocked application control events to {} with retention and recent events.",
            counted(verified_groups, "log group")
        );
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, read_any, passes),
        ));
    }
    let mut eval = regional(
        "CloudWatch application control event logging",
        "AWS Systems Manager GetParameter, ListAssociations and CloudWatch Logs DescribeLogGroups, FilterLogEvents",
        verdicts,
    );
    if window_hours.is_none() {
        eval = downgrade_missing_setting(
            eval,
            "cw-app-control-event-window",
            "Application control event window",
            &CW_APP_CONTROL_EVENT_WINDOW_HOURS,
        );
    }
    eval.with_judging(settings.clone(), to_judged_value(inputs))
}

/// #13 `aws-unsupported-online-service-runtimes` (`ISM-1905`).
/// Evaluates AWS Security Hub CSPM controls `Lambda.2`, `EKS.2`, and `EKS.9` using AWS's
/// authoritative live support schedules (no hardcoded EOL version table).
pub(crate) async fn unsupported_online_service_runtimes<S: Source>(
    source: &S,
    security_hub_by_region: &RegionalSecurityHub,
    deadline: Instant,
) -> Evaluation {
    let mut judged: usize = 0;
    let mut verdicts = Vec::with_capacity(security_hub_by_region.len());
    for (region, hub_res) in security_hub_by_region {
        match hub_res {
            Err(error) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, SECURITYHUB_HUB_CALL.to_owned()),
                ));
                continue;
            }
            Ok(false) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Insufficient(
                        "Security Hub CSPM is not enabled in this Region; Lambda.2, EKS.2, and EKS.9 runtime findings cannot be read."
                            .to_owned(),
                    ),
                ));
                continue;
            }
            Ok(true) => {}
        }
        match by(
            deadline,
            all_pages(|token| source.enabled_standards(region, token)),
        )
        .await
        {
            Err(error) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(error, SECURITYHUB_STANDARDS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(standards) if !standards.contains(&StandardStatus::Ready) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Insufficient(
                        "Security Hub CSPM has no ready standard in this Region.".to_owned(),
                    ),
                ));
                continue;
            }
            Ok(_) => {}
        }
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut gaps = Vec::new();
        match by(deadline, source.security_hub_runtime_controls(region)).await {
            Ok(controls) => {
                let by_id: BTreeMap<String, &SecurityHubControlStatus> = controls
                    .iter()
                    .map(|ctrl| (normalize_token(&ctrl.control_id), ctrl))
                    .collect();
                for required in SECURITY_HUB_RUNTIME_CONTROLS {
                    match by_id.get(&normalize_token(required)) {
                        Some(ctrl) => {
                            let status_norm = ctrl.status.as_deref().map(normalize_token);
                            let update_norm = ctrl.update_status.as_deref().map(normalize_token);
                            match status_norm.as_deref() {
                                Some("enabled") => {
                                    if matches!(update_norm.as_deref(), Some("updating")) {
                                        unproven.push(format!(
                                            "Security Hub control {required} is still updating and cannot be proven enabled."
                                        ));
                                    }
                                }
                                Some("disabled") => unproven.push(format!(
                                    "Security Hub control {required} is DISABLED in this Region; cannot pass on zero findings."
                                )),
                                Some("not_found") => unproven.push(format!(
                                    "Security Hub control {required} is not enabled by any active standard in this Region; cannot pass on zero findings."
                                )),
                                other => unproven.push(format!(
                                    "Security Hub control {required} reported an unknown or missing status ({}); cannot prove control enablement.",
                                    other.unwrap_or("missing")
                                )),
                            }
                        }
                        None => unproven.push(format!(
                            "Security Hub control {required} was not returned as enabled in this Region; cannot pass on zero findings."
                        )),
                    }
                }
            }
            Err(error) => gaps.push(Gap::call(SECURITYHUB_CONTROLS_CALL, error)),
        }
        let findings = match by(
            deadline,
            all_pages(|token| source.security_hub_runtime_findings(region, token)),
        )
        .await
        {
            Ok(list) => {
                for finding in &list {
                    if let (Some(arn), Some(id)) = (&finding.resource_arn, &finding.resource_id) {
                        source.left_out().belongs_by_name(
                            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
                            arn,
                            id,
                            &format!("online-service/{region}/{id}"),
                        );
                    }
                }
                Some(source.left_out().keep_mentions(
                    rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
                    list,
                    |finding| finding.resource_arn.as_deref(),
                ))
            }
            Err(error) => {
                gaps.push(Gap::call(SECURITYHUB_FINDINGS_CALL, error));
                None
            }
        };
        let mut passed_count: usize = 0;
        if let Some(findings) = &findings {
            for finding in findings {
                let control_matches = SECURITY_HUB_RUNTIME_CONTROLS
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&finding.control_id));
                if !control_matches {
                    continue;
                }
                if finding
                    .record_state
                    .as_deref()
                    .is_some_and(|s| normalize_token(s) == "archived")
                {
                    continue;
                }
                if finding
                    .workflow_status
                    .as_deref()
                    .is_some_and(|s| normalize_token(s) == "suppressed")
                {
                    continue;
                }
                judged = judged.saturating_add(1);
                let resource = finding.resource_id.as_deref().unwrap_or("unnamed resource");
                match finding
                    .compliance_status
                    .as_deref()
                    .map(normalize_token)
                    .as_deref()
                {
                    Some("passed") => {
                        if let Some(next) = passed_count.checked_add(1) {
                            passed_count = next;
                        }
                    }
                    Some("failed") => failures.push(Failure::regional("online-service", region, finding.resource_id.as_deref().unwrap_or_default(), format!(
                        "Security Hub control {} FAILED for {resource} (unsupported runtime or Kubernetes version).",
                        finding.control_id
                    ))),
                    Some("warning" | "not_available") => unproven.push(format!(
                        "Security Hub control {} reported {} for {resource}.",
                        finding.control_id,
                        finding.compliance_status.as_deref().unwrap_or("unknown")
                    )),
                    _ => unproven.push(format!(
                        "Security Hub control {} reported an undocumented or missing compliance status for {resource}.",
                        finding.control_id
                    )),
                }
            }
        }
        let passes = if passed_count == 0 {
            "Security Hub CSPM controls Lambda.2, EKS.2, and EKS.9 are enabled; zero active failed findings."
                .to_owned()
        } else {
            format!(
                "Security Hub CSPM controls Lambda.2, EKS.2, and EKS.9 are enabled; {} passed with zero failures.",
                counted(passed_count, "runtime finding")
            )
        };
        verdicts.push((
            region.clone(),
            settle_region(failures, unproven, gaps, true, passes),
        ));
    }
    not_applicable_when_nothing_left(
        regional(
            "Supported Lambda and EKS runtimes",
            "AWS Security Hub DescribeHub, GetEnabledStandards, BatchGetSecurityControls and GetFindings",
            verdicts,
        ),
        source.left_out(),
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        judged,
    )
}

/// Helper used by backup rules when an account-wide precondition (such as zero vaults across all
/// selected Regions) downgrades a clean Pass to `InsufficientEvidence` while keeping any failures
/// or coverage gaps intact.
pub(crate) fn downgrade_empty_pass(
    mut evaluation: Evaluation,
    key: &str,
    label: &str,
    detail: &str,
    source: &str,
) -> Evaluation {
    evaluation.failing_resources = None;
    evaluation.facts.push(Fact {
        ..fact(key, label, detail, source)
    });
    if evaluation.outcome == Outcome::Passed {
        evaluation.outcome = Outcome::InsufficientEvidence;
    }
    evaluation
}

/// Nothing of the kind the test checks exists and every listing finished: the test does not
/// apply, whatever its settings. A gap keeps the result undecided.
pub(crate) fn not_applicable_when_none(
    mut evaluation: Evaluation,
    key: &str,
    label: &str,
    detail: &str,
    source: &str,
) -> Evaluation {
    evaluation.facts.push(fact(key, label, detail, source));
    if evaluation.coverage.state() == crate::connector_contract::CoverageState::Complete {
        evaluation.outcome = Outcome::NotApplicable;
    }
    evaluation
}

/// Like [`downgrade_empty_pass`], where the account does not use the service the test reads: records
/// `not_in_use` in coverage, so the result names that rather than a setting or missing evidence.
pub(crate) fn not_in_use(
    evaluation: Evaluation,
    key: &str,
    label: &str,
    detail: &str,
    source: &str,
) -> Evaluation {
    let mut evaluation = downgrade_empty_pass(evaluation, key, label, detail, source);
    evaluation.coverage = evaluation
        .coverage
        .and(true, crate::connector_contract::CoverageReason::NotInUse);
    evaluation
}

/// Like [`downgrade_empty_pass`], for a required test setting that is not set: records
/// `setting_not_set` in coverage and the blocking parameter key when the outcome cannot be decided.
pub(crate) fn downgrade_missing_setting(
    evaluation: Evaluation,
    key: &str,
    label: &str,
    parameter: &Parameter,
) -> Evaluation {
    let detail = test_settings::missing_setting_detail(parameter);
    let evaluation = downgrade_empty_pass(evaluation, key, label, &detail, "Test settings");
    if evaluation.outcome == Outcome::InsufficientEvidence {
        evaluation.setting_not_set(true, [parameter.key])
    } else {
        evaluation
    }
}
