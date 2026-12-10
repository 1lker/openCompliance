//! `aws-guardduty-runtime-and-server-coverage` (IAN-499, `ISM-1906` and `ISM-1907`).
//!
//! Verifies per selected AWS Region that an `ENABLED` Amazon GuardDuty detector activates
//! `FLOW_LOGS`, `DNS_LOGS`, and `RUNTIME_MONITORING` (plus `EC2_AGENT_MANAGEMENT` whenever
//! EC2 instances run in the Region) and that `guardduty:ListCoverage` reports `HEALTHY`
//! coverage across every running internet-facing (`ISM-1906`) and non-internet-facing
//! (`ISM-1907`) EC2 instance and every covered EKS/ECS cluster.

use std::collections::{BTreeMap, BTreeSet};

use chrono::SecondsFormat;
use tokio::time::Instant;

use super::{
    Ec2Exposure, Evaluation, Gap, RegionVerdict, RegionalGuardDutyDetectors, all_pages, by,
    classify_ec2_exposure, count_running_ec2_by_exposure, essential_eight::RegionalEc2, regional,
};
use crate::aws_connector::{
    essential_eight_constants::normalize_token,
    source::{
        CallError, Ec2Instance, GuardDutyCoverageResource, GuardDutyDetector,
        GuardDutyDetectorFeature, Source,
    },
};

const EC2_INSTANCES_CALL: &str = "EC2 DescribeInstances";
const GUARDDUTY_LIST_DETECTORS_CALL: &str = "GuardDuty ListDetectors";
const GUARDDUTY_GET_DETECTOR_CALL: &str = "GuardDuty GetDetector";
const GUARDDUTY_LIST_COVERAGE_CALL: &str = "GuardDuty ListCoverage";

const REQUIRED_DETECTOR_FEATURES: &[&str] = &["FLOW_LOGS", "DNS_LOGS", "RUNTIME_MONITORING"];
const EC2_AGENT_MANAGEMENT_CONFIG: &str = "EC2_AGENT_MANAGEMENT";

#[derive(Clone, Debug, PartialEq, Eq)]
enum FeatureState {
    Enabled,
    Disabled,
    Missing,
    Unknown(String),
}

impl FeatureState {
    fn from_status(status: Option<&str>) -> Self {
        match status.map(normalize_token).as_deref() {
            Some("enabled") => Self::Enabled,
            Some("disabled") => Self::Disabled,
            Some("") | None => Self::Missing,
            Some(_) => Self::Unknown(status.unwrap_or_default().trim().to_owned()),
        }
    }

    fn display_label(&self) -> String {
        match self {
            Self::Enabled => "ENABLED".to_owned(),
            Self::Disabled => "DISABLED".to_owned(),
            Self::Missing => "MISSING".to_owned(),
            Self::Unknown(raw) => raw.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoverageHealth {
    Healthy,
    Unhealthy,
    Unknown,
}

struct RegionEc2Inventory<'a> {
    running: BTreeMap<String, (&'a Ec2Instance, Ec2Exposure)>,
    non_running: BTreeSet<String>,
    internet_facing: usize,
    non_internet_facing: usize,
}

fn classify_coverage_health(status: Option<&str>) -> CoverageHealth {
    match status.map(normalize_token).as_deref() {
        Some("healthy") => CoverageHealth::Healthy,
        Some("unhealthy") => CoverageHealth::Unhealthy,
        _ => CoverageHealth::Unknown,
    }
}

fn exposure_label(exposure: Ec2Exposure) -> &'static str {
    match exposure {
        Ec2Exposure::InternetFacing => "internet-facing (ISM-1906)",
        Ec2Exposure::NonInternetFacing => "non-internet-facing (ISM-1907)",
    }
}

fn find_feature<'a>(
    detector: &'a GuardDutyDetector,
    feature_name: &str,
) -> Option<&'a GuardDutyDetectorFeature> {
    let target = normalize_token(feature_name);
    detector
        .features
        .iter()
        .find(|feat| normalize_token(&feat.name) == target)
}

fn feature_state(detector: &GuardDutyDetector, feature_name: &str) -> FeatureState {
    match find_feature(detector, feature_name) {
        None => FeatureState::Disabled,
        Some(feat) => FeatureState::from_status(feat.status.as_deref()),
    }
}

fn ec2_agent_management_state(detector: &GuardDutyDetector) -> FeatureState {
    let Some(runtime) = find_feature(detector, "RUNTIME_MONITORING") else {
        return FeatureState::Disabled;
    };
    let target = normalize_token(EC2_AGENT_MANAGEMENT_CONFIG);
    match runtime
        .additional_configuration
        .iter()
        .find(|cfg| normalize_token(&cfg.name) == target)
    {
        None => FeatureState::Disabled,
        Some(cfg) => FeatureState::from_status(cfg.status.as_deref()),
    }
}

fn format_coverage_metadata(res: &GuardDutyCoverageResource) -> String {
    let mut parts = Vec::new();
    if let Some(version) = res
        .agent_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("agentVersion={version}"));
    }
    if let Some(issue) = res
        .issue
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("issue=\"{issue}\""));
    }
    if let Some(updated_at) = res.updated_at {
        parts.push(format!(
            "updatedAt={}",
            updated_at.to_rfc3339_opts(SecondsFormat::Secs, true)
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn evaluate_detector_features(
    detector: &GuardDutyDetector,
    running_ec2_count: Option<usize>,
    failures: &mut Vec<String>,
    unproven: &mut Vec<String>,
) -> String {
    let mut summary_parts = Vec::with_capacity(4);

    for &feature_name in REQUIRED_DETECTOR_FEATURES {
        let state = feature_state(detector, feature_name);
        summary_parts.push(format!("{feature_name}={}", state.display_label()));
        match state {
            FeatureState::Enabled => {}
            FeatureState::Disabled => failures.push(format!(
                "GuardDuty detector {} has required feature {feature_name} disabled.",
                detector.id
            )),
            FeatureState::Missing => unproven.push(format!(
                "GuardDuty detector {} omitted status for feature {feature_name}.",
                detector.id
            )),
            FeatureState::Unknown(raw) => unproven.push(format!(
                "GuardDuty detector {} reported unrecognized status {raw} for feature {feature_name}.",
                detector.id
            )),
        }
    }

    let ec2_mgmt = ec2_agent_management_state(detector);
    summary_parts.push(format!(
        "{EC2_AGENT_MANAGEMENT_CONFIG}={}",
        ec2_mgmt.display_label()
    ));
    match (running_ec2_count, ec2_mgmt) {
        (Some(0) | None, _) => {}
        (Some(_), FeatureState::Enabled) => {}
        (Some(_), FeatureState::Disabled) => failures.push(format!(
            "GuardDuty detector {} has RUNTIME_MONITORING additional configuration {EC2_AGENT_MANAGEMENT_CONFIG} disabled while EC2 instances are running.",
            detector.id
        )),
        (Some(_), FeatureState::Missing) => unproven.push(format!(
            "GuardDuty detector {} omitted status for {EC2_AGENT_MANAGEMENT_CONFIG}.",
            detector.id
        )),
        (Some(_), FeatureState::Unknown(raw)) => unproven.push(format!(
            "GuardDuty detector {} reported unrecognized status {raw} for {EC2_AGENT_MANAGEMENT_CONFIG}.",
            detector.id
        )),
    }

    summary_parts.join(", ")
}

/// Evaluates `aws-guardduty-runtime-and-server-coverage` across all selected Regions.
pub(crate) async fn guardduty_runtime_and_server_coverage<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    detectors_by_region: &RegionalGuardDutyDetectors,
    deadline: Instant,
) -> Evaluation {
    let ec2_map: BTreeMap<&str, &Result<Vec<Ec2Instance>, CallError>> = ec2_by_region
        .iter()
        .map(|(region, res)| (region.as_str(), res))
        .collect();

    let mut verdicts = Vec::with_capacity(detectors_by_region.len());

    for (region, detectors_res) in detectors_by_region {
        let detector_ids = match detectors_res {
            Err(error) => {
                verdicts.push((
                    region.clone(),
                    RegionVerdict::Unread(*error, GUARDDUTY_LIST_DETECTORS_CALL.to_owned()),
                ));
                continue;
            }
            Ok(ids) => ids,
        };

        if detector_ids.is_empty() {
            verdicts.push((
                region.clone(),
                RegionVerdict::Insufficient(
                    "No GuardDuty detector is enabled in this Region (paid service).".to_owned(),
                ),
            ));
            continue;
        }

        let mut enabled_detectors = Vec::new();
        let mut detector_unproven = Vec::new();
        let mut detector_gaps = Vec::new();
        let mut read_any_detector = false;

        for detector_id in detector_ids {
            match by(deadline, source.guardduty_detector(region, detector_id)).await {
                Err(error) => detector_gaps.push(Gap::call_for(
                    GUARDDUTY_GET_DETECTOR_CALL,
                    detector_id,
                    error,
                )),
                Ok(det) => {
                    read_any_detector = true;
                    match det.status.as_deref().map(normalize_token).as_deref() {
                        Some("enabled") => enabled_detectors.push(det),
                        Some("disabled") => {}
                        Some(_) => detector_unproven.push(format!(
                            "GuardDuty detector {} reported unrecognized status {}.",
                            det.id,
                            det.status.as_deref().unwrap_or_default().trim()
                        )),
                        None => detector_unproven.push(format!(
                            "GuardDuty detector {} omitted its detector status.",
                            det.id
                        )),
                    }
                }
            }
        }

        if enabled_detectors.is_empty() {
            let verdict = if !detector_gaps.is_empty() || !detector_unproven.is_empty() {
                RegionVerdict::Findings {
                    failures: Vec::new(),
                    unproven: detector_unproven,
                    read: read_any_detector,
                    gaps: detector_gaps,
                }
            } else {
                RegionVerdict::Insufficient(
                    "No GuardDuty detector is enabled in this Region (paid service).".to_owned(),
                )
            };
            verdicts.push((region.clone(), verdict));
            continue;
        }

        let mut failures = Vec::new();
        let mut unproven = detector_unproven;
        let mut gaps = detector_gaps;
        let mut info = Vec::new();
        let mut read_any = read_any_detector;

        let ec2_state: Option<RegionEc2Inventory<'_>> = match ec2_map.get(region.as_str()).copied()
        {
            Some(Ok(instances)) => {
                read_any = true;
                let (internet_facing, non_internet_facing) =
                    count_running_ec2_by_exposure(instances);
                let mut running = BTreeMap::new();
                let mut non_running = BTreeSet::new();
                for inst in instances {
                    let norm_id = normalize_token(&inst.id);
                    if norm_id.is_empty() {
                        if inst.running {
                            unproven.push(
                                "EC2 DescribeInstances returned a running instance without an instance ID."
                                    .to_owned(),
                            );
                        }
                        continue;
                    }
                    if inst.running {
                        running.insert(norm_id, (inst, classify_ec2_exposure(inst)));
                    } else {
                        non_running.insert(norm_id);
                    }
                }
                Some(RegionEc2Inventory {
                    running,
                    non_running,
                    internet_facing,
                    non_internet_facing,
                })
            }
            Some(Err(error)) => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, *error));
                None
            }
            None => {
                gaps.push(Gap::call(EC2_INSTANCES_CALL, CallError::Unavailable));
                None
            }
        };

        let running_ec2_count = ec2_state
            .as_ref()
            .and_then(|inv| inv.internet_facing.checked_add(inv.non_internet_facing));

        // Track EC2 coverage entries aggregated across enabled detectors in this Region.
        let mut ec2_coverage_by_id: BTreeMap<String, Vec<GuardDutyCoverageResource>> =
            BTreeMap::new();
        let mut coverage_read_succeeded = false;

        for det in &enabled_detectors {
            let mut cluster_count: usize = 0;
            let feature_summary =
                evaluate_detector_features(det, running_ec2_count, &mut failures, &mut unproven);

            match by(
                deadline,
                all_pages(|token| source.guardduty_coverage(region, &det.id, token)),
            )
            .await
            {
                Err(error) => {
                    gaps.push(Gap::call_for(GUARDDUTY_LIST_COVERAGE_CALL, &det.id, error));
                }
                Ok(resources) => {
                    read_any = true;
                    coverage_read_succeeded = true;
                    for res in resources {
                        let res_type_norm = res.resource_type.as_deref().map(normalize_token);
                        match res_type_norm.as_deref() {
                            Some("ec2") => {
                                let norm_id = normalize_token(&res.resource_id);
                                if norm_id.is_empty() {
                                    unproven.push(format!(
                                        "GuardDuty ListCoverage for detector {} returned an EC2 entry without a resource ID.",
                                        det.id
                                    ));
                                    continue;
                                }
                                ec2_coverage_by_id.entry(norm_id).or_default().push(res);
                            }
                            Some("eks") | Some("ecs") => {
                                cluster_count = cluster_count.saturating_add(1);
                                let kind = res_type_norm
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_ascii_uppercase();
                                let meta = format_coverage_metadata(&res);
                                match classify_coverage_health(res.coverage_status.as_deref()) {
                                    CoverageHealth::Healthy => {
                                        info.push(format!(
                                            "{kind} cluster {}: coverageStatus=HEALTHY{meta}.",
                                            res.resource_id
                                        ));
                                    }
                                    CoverageHealth::Unhealthy => {
                                        failures.push(format!(
                                            "{kind} cluster {} reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                            res.resource_id
                                        ));
                                    }
                                    CoverageHealth::Unknown => {
                                        let raw = res
                                            .coverage_status
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or("omitted");
                                        unproven.push(format!(
                                            "{kind} cluster {} reported unrecognized or missing GuardDuty coverageStatus ({raw}){meta}.",
                                            res.resource_id
                                        ));
                                    }
                                }
                            }
                            _ => {
                                let raw_type = res
                                    .resource_type
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("omitted");
                                let meta = format_coverage_metadata(&res);
                                match classify_coverage_health(res.coverage_status.as_deref()) {
                                    CoverageHealth::Unhealthy => failures.push(format!(
                                        "GuardDuty covered resource {} (type {raw_type}) reports coverageStatus=UNHEALTHY{meta}.",
                                        res.resource_id
                                    )),
                                    _ => unproven.push(format!(
                                        "GuardDuty covered resource {} reported unrecognized or missing resourceType ({raw_type}){meta}.",
                                        res.resource_id
                                    )),
                                }
                            }
                        }
                    }
                }
            }

            let ec2_summary = match &ec2_state {
                Some(inv) => format!(
                    "running EC2: {} internet-facing (ISM-1906), {} non-internet-facing (ISM-1907)",
                    inv.internet_facing, inv.non_internet_facing
                ),
                None => "running EC2: unread".to_owned(),
            };
            info.push(format!(
                "GuardDuty detector {}: {feature_summary}; {ec2_summary}; covered EKS/ECS clusters: {cluster_count}.",
                det.id
            ));
        }

        if coverage_read_succeeded {
            match &ec2_state {
                Some(inv) => {
                    for (norm_id, (inst, exposure)) in &inv.running {
                        let exp = exposure_label(*exposure);
                        match ec2_coverage_by_id.get(norm_id) {
                            None => {
                                failures.push(format!(
                                    "Running EC2 instance {} ({exp}) is absent from GuardDuty ListCoverage.",
                                    inst.id
                                ));
                            }
                            Some(entries) => {
                                for entry in entries {
                                    let meta = format_coverage_metadata(entry);
                                    match classify_coverage_health(entry.coverage_status.as_deref())
                                    {
                                        CoverageHealth::Healthy => {
                                            info.push(format!(
                                                "EC2 instance {} ({exp}): coverageStatus=HEALTHY{meta}.",
                                                inst.id
                                            ));
                                        }
                                        CoverageHealth::Unhealthy => {
                                            failures.push(format!(
                                                "Running EC2 instance {} ({exp}) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                                inst.id
                                            ));
                                        }
                                        CoverageHealth::Unknown => {
                                            let raw = entry
                                                .coverage_status
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|s| !s.is_empty())
                                                .unwrap_or("omitted");
                                            unproven.push(format!(
                                                "Running EC2 instance {} ({exp}) reported unrecognized or missing GuardDuty coverageStatus ({raw}){meta}.",
                                                inst.id
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Surface any UNHEALTHY EC2 coverage entry whose instance is not known to be
                    // stopped/terminated (only skip instances EC2 explicitly reported as non-running).
                    for (norm_id, entries) in &ec2_coverage_by_id {
                        if inv.running.contains_key(norm_id) || inv.non_running.contains(norm_id) {
                            continue;
                        }
                        for entry in entries {
                            if classify_coverage_health(entry.coverage_status.as_deref())
                                == CoverageHealth::Unhealthy
                            {
                                let meta = format_coverage_metadata(entry);
                                failures.push(format!(
                                    "EC2 instance {} (exposure unclassified) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                    entry.resource_id
                                ));
                            }
                        }
                    }
                }
                None => {
                    // EC2 inventory could not be read (gap already recorded), but still fail on
                    // any explicitly UNHEALTHY EC2 resource returned by GuardDuty ListCoverage.
                    for entries in ec2_coverage_by_id.values() {
                        for entry in entries {
                            let meta = format_coverage_metadata(entry);
                            if classify_coverage_health(entry.coverage_status.as_deref())
                                == CoverageHealth::Unhealthy
                            {
                                failures.push(format!(
                                    "EC2 instance {} (exposure unread) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                    entry.resource_id
                                ));
                            }
                        }
                    }
                }
            }
        }

        verdicts.push((
            region.clone(),
            RegionVerdict::Detailed {
                failures,
                unproven,
                read: read_any,
                gaps,
                info,
            },
        ));
    }

    regional(
        "GuardDuty Runtime Monitoring and server coverage",
        "GuardDuty GetDetector, ListCoverage and EC2 DescribeInstances",
        verdicts,
    )
}
