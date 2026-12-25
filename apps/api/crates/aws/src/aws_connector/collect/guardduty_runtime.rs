//! `aws-guardduty-runtime-and-server-coverage` (`ISM-1906` and `ISM-1907`).
//!
//! Verifies per selected AWS Region that an `ENABLED` Amazon GuardDuty detector activates
//! `FLOW_LOGS`, `DNS_LOGS`, and `RUNTIME_MONITORING` (plus automated agent management matching
//! the Region's workloads: `EC2_AGENT_MANAGEMENT` for running EC2 instances,
//! `EKS_ADDON_MANAGEMENT` for EKS clusters, and `ECS_FARGATE_AGENT_MANAGEMENT` for Fargate ECS
//! clusters) whenever EC2, EKS, or ECS workloads exist in the Region, and that
//! `guardduty:ListCoverage` reports `HEALTHY` coverage across every running internet-facing
//! (`ISM-1906`) and non-internet-facing (`ISM-1907`) EC2 instance and every covered EKS/ECS
//! cluster.

use super::Failure;
use std::collections::{BTreeMap, BTreeSet};

use chrono::SecondsFormat;
use tokio::time::Instant;

use super::{
    ELB_V2_LOAD_BALANCERS_CALL, Ec2Exposure, Evaluation, Gap, RegionVerdict, RegionalElbExposure,
    RegionalGuardDutyState, all_pages, by, classify_ec2_exposure, count_running_ec2_by_exposure,
    essential_eight::{RegionalEc2, not_applicable_when_nothing_left, other},
    regional,
};
use crate::aws_connector::{
    essential_eight_constants::normalize_token,
    left_out, rules,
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
const EKS_ADDON_MANAGEMENT_CONFIG: &str = "EKS_ADDON_MANAGEMENT";
const ECS_FARGATE_AGENT_MANAGEMENT_CONFIG: &str = "ECS_FARGATE_AGENT_MANAGEMENT";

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
    running: BTreeMap<String, (&'a Ec2Instance, Option<Ec2Exposure>)>,
    non_running: BTreeSet<String>,
    /// The running servers the test judges.
    running_total: usize,
    /// Those and the ones left out: any of them needs the detector's features.
    any_running: usize,
    /// "other " where servers were left out.
    other: &'static str,
    exposure_counts: Option<(usize, usize)>,
}

fn classify_coverage_health(status: Option<&str>) -> CoverageHealth {
    match status.map(normalize_token).as_deref() {
        Some("healthy") => CoverageHealth::Healthy,
        Some("unhealthy") => CoverageHealth::Unhealthy,
        _ => CoverageHealth::Unknown,
    }
}

fn exposure_label(exposure: Option<Ec2Exposure>) -> &'static str {
    match exposure {
        Some(Ec2Exposure::InternetFacing) => "internet-facing (ISM-1906)",
        Some(Ec2Exposure::NonInternetFacing) => "non-internet-facing (ISM-1907)",
        None => "exposure unread",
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

#[derive(Clone, Copy, Debug)]
struct DetectorWorkloadScope {
    running_ec2_count: Option<usize>,
    has_eks: bool,
    has_ecs_any: bool,
    has_ecs_fargate: bool,
    coverage_read_succeeded: bool,
}

impl DetectorWorkloadScope {
    fn has_running_ec2(self) -> bool {
        self.running_ec2_count.is_some_and(|n| n > 0)
    }

    fn has_confirmed_workloads(self) -> bool {
        self.has_running_ec2() || self.has_eks || self.has_ecs_any
    }

    fn confirmed_zero_workloads(self) -> bool {
        self.running_ec2_count == Some(0)
            && !self.has_eks
            && !self.has_ecs_any
            && self.coverage_read_succeeded
    }
}

struct FeatureEvalOut<'a> {
    summary_parts: Vec<String>,
    region: &'a str,
    failures: &'a mut Vec<Failure>,
    unproven: &'a mut Vec<String>,
}

impl FeatureEvalOut<'_> {
    fn check_runtime_additional_config(
        &mut self,
        detector: &GuardDutyDetector,
        config_name: &str,
        required: bool,
        workload_phrase: &str,
        always_in_summary: bool,
    ) {
        let state = runtime_additional_config_state(detector, config_name);
        if always_in_summary || required || state != FeatureState::Disabled {
            let entry = format!("{config_name}={}", state.display_label());
            self.summary_parts.push(entry);
        }
        if !required {
            return;
        }
        match state {
            FeatureState::Enabled => {}
            FeatureState::Disabled => self.failures.push(Failure::regional("guardduty-detector", self.region, &detector.id, format!(
                "GuardDuty detector {} has RUNTIME_MONITORING additional configuration {config_name} disabled while {workload_phrase}.",
                detector.id
            ))),
            FeatureState::Missing => self.unproven.push(format!(
                "GuardDuty detector {} omitted status for {config_name}.",
                detector.id
            )),
            FeatureState::Unknown(raw) => self.unproven.push(format!(
                "GuardDuty detector {} reported unrecognized status {raw} for {config_name}.",
                detector.id
            )),
        }
    }
}

fn runtime_additional_config_state(
    detector: &GuardDutyDetector,
    config_name: &str,
) -> FeatureState {
    let Some(runtime) = find_feature(detector, "RUNTIME_MONITORING") else {
        return FeatureState::Disabled;
    };
    let target = normalize_token(config_name);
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
    if res.ecs_is_fargate
        && res
            .resource_type
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("ecs"))
    {
        parts.push("launchType=Fargate".to_owned());
    }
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

fn record_cluster_coverage(
    region: &str,
    kind: &str,
    res: &GuardDutyCoverageResource,
    failures: &mut Vec<Failure>,
    unproven: &mut Vec<String>,
    info: &mut Vec<String>,
) {
    let meta = format_coverage_metadata(res);
    match classify_coverage_health(res.coverage_status.as_deref()) {
        CoverageHealth::Healthy => {
            info.push(format!(
                "{kind} cluster {}: coverageStatus=HEALTHY{meta}.",
                res.resource_id
            ));
        }
        CoverageHealth::Unhealthy => {
            failures.push(Failure::regional(
                kind,
                region,
                &res.resource_id,
                format!(
                    "{kind} cluster {} reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                    res.resource_id
                ),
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

fn format_detector_feature_summary(detector: &GuardDutyDetector) -> String {
    let mut summary_parts = Vec::with_capacity(6);
    for &feature_name in REQUIRED_DETECTOR_FEATURES {
        let state = feature_state(detector, feature_name);
        summary_parts.push(format!("{feature_name}={}", state.display_label()));
    }
    let ec2_state = runtime_additional_config_state(detector, EC2_AGENT_MANAGEMENT_CONFIG);
    summary_parts.push(format!(
        "{EC2_AGENT_MANAGEMENT_CONFIG}={}",
        ec2_state.display_label()
    ));
    for config_name in [
        EKS_ADDON_MANAGEMENT_CONFIG,
        ECS_FARGATE_AGENT_MANAGEMENT_CONFIG,
    ] {
        let state = runtime_additional_config_state(detector, config_name);
        if state != FeatureState::Disabled {
            summary_parts.push(format!("{config_name}={}", state.display_label()));
        }
    }
    summary_parts.join(", ")
}

fn evaluate_detector_features(
    region: &str,
    detector: &GuardDutyDetector,
    scope: DetectorWorkloadScope,
    failures: &mut Vec<Failure>,
    unproven: &mut Vec<String>,
) -> String {
    if !scope.has_confirmed_workloads() {
        return format_detector_feature_summary(detector);
    }

    let mut out = FeatureEvalOut {
        region,
        summary_parts: Vec::with_capacity(6),
        failures,
        unproven,
    };

    for &feature_name in REQUIRED_DETECTOR_FEATURES {
        let state = feature_state(detector, feature_name);
        let entry = format!("{feature_name}={}", state.display_label());
        out.summary_parts.push(entry);
        match state {
            FeatureState::Enabled => {}
            FeatureState::Disabled => out.failures.push(Failure::regional("guardduty-detector", region, &detector.id, format!(
                "GuardDuty detector {} has required feature {feature_name} disabled.",
                detector.id
            ))),
            FeatureState::Missing => out.unproven.push(format!(
                "GuardDuty detector {} omitted status for feature {feature_name}.",
                detector.id
            )),
            FeatureState::Unknown(raw) => out.unproven.push(format!(
                "GuardDuty detector {} reported unrecognized status {raw} for feature {feature_name}.",
                detector.id
            )),
        }
    }

    out.check_runtime_additional_config(
        detector,
        EC2_AGENT_MANAGEMENT_CONFIG,
        scope.has_running_ec2(),
        "EC2 instances are running",
        true,
    );
    out.check_runtime_additional_config(
        detector,
        EKS_ADDON_MANAGEMENT_CONFIG,
        scope.has_eks,
        "EKS clusters are present",
        false,
    );
    out.check_runtime_additional_config(
        detector,
        ECS_FARGATE_AGENT_MANAGEMENT_CONFIG,
        scope.has_ecs_fargate,
        "Fargate ECS clusters are present",
        false,
    );

    out.summary_parts.join(", ")
}

/// Evaluates `aws-guardduty-runtime-and-server-coverage` across all selected Regions.
pub(crate) async fn guardduty_runtime_and_server_coverage<S: Source>(
    source: &S,
    ec2_by_region: &RegionalEc2,
    elb_exposure: &RegionalElbExposure,
    guardduty_state: &RegionalGuardDutyState,
    deadline: Instant,
) -> Evaluation {
    let ec2_map: BTreeMap<&str, &Result<Vec<Ec2Instance>, CallError>> = ec2_by_region
        .iter()
        .map(|(region, res)| (region.as_str(), res))
        .collect();

    let mut judged: usize = 0;
    let mut verdicts = Vec::with_capacity(guardduty_state.detectors_by_region.len());

    for (region, detectors_res) in &guardduty_state.detectors_by_region {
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

        let mut enabled_detectors: Vec<&GuardDutyDetector> = Vec::new();
        let mut detector_unproven = Vec::new();
        let mut detector_gaps = Vec::new();
        let mut read_any_detector = false;

        for detector_id in detector_ids {
            match guardduty_state
                .detector_details
                .get(&(region.clone(), detector_id.clone()))
            {
                None => detector_gaps.push(Gap::call_for(
                    GUARDDUTY_GET_DETECTOR_CALL,
                    detector_id,
                    CallError::Unavailable,
                )),
                Some(Err(error)) => detector_gaps.push(Gap::call_for(
                    GUARDDUTY_GET_DETECTOR_CALL,
                    detector_id,
                    *error,
                )),
                Some(Ok(det)) => {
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
                let running_total = instances.iter().filter(|i| i.judged()).count();
                judged = judged.saturating_add(running_total);
                let resolved_targets = if running_total == 0 {
                    None
                } else {
                    match elb_exposure.get(region.as_str()) {
                        Some(exp) if exp.is_complete() => {
                            read_any |= exp.read_any;
                            Some(&exp.targets)
                        }
                        Some(exp) => {
                            read_any |= exp.read_any;
                            gaps.extend(exp.gaps.iter().cloned());
                            unproven.extend(exp.unproven.iter().cloned());
                            None
                        }
                        None => {
                            gaps.push(Gap::call(
                                ELB_V2_LOAD_BALANCERS_CALL,
                                CallError::Unavailable,
                            ));
                            None
                        }
                    }
                };
                let exposure_counts = if running_total == 0 {
                    Some((0, 0))
                } else {
                    resolved_targets
                        .map(|targets| count_running_ec2_by_exposure(instances, targets))
                };
                let mut running = BTreeMap::new();
                let mut non_running = BTreeSet::new();
                for inst in instances {
                    if inst.left_out {
                        continue;
                    }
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
                        let exp =
                            resolved_targets.map(|targets| classify_ec2_exposure(inst, targets));
                        running.insert(norm_id, (inst, exp));
                    } else {
                        non_running.insert(norm_id);
                    }
                }
                Some(RegionEc2Inventory {
                    running,
                    non_running,
                    running_total,
                    any_running: instances.iter().filter(|i| i.running).count(),
                    other: other(Some(instances)),
                    exposure_counts,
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

        let running_ec2_count = ec2_state.as_ref().map(|inv| inv.any_running);

        // Track EC2 coverage entries aggregated across enabled detectors in this Region.
        let mut ec2_coverage_by_id: BTreeMap<String, Vec<GuardDutyCoverageResource>> =
            BTreeMap::new();
        let mut any_coverage_read_succeeded = false;
        let mut all_coverage_reads_succeeded = true;

        for det in enabled_detectors {
            let mut cluster_count: usize = 0;
            let mut other_clusters = "";
            let mut det_has_eks = false;
            let mut det_has_ecs_any = false;
            let mut det_has_ecs_fargate = false;
            let mut det_coverage_read_succeeded = false;

            match by(
                deadline,
                all_pages(|token| source.guardduty_coverage(region, &det.id, token)),
            )
            .await
            {
                Err(error) => {
                    all_coverage_reads_succeeded = false;
                    gaps.push(Gap::call_for(GUARDDUTY_LIST_COVERAGE_CALL, &det.id, error));
                }
                Ok(resources) => {
                    read_any = true;
                    det_coverage_read_succeeded = true;
                    any_coverage_read_succeeded = true;
                    let mut resources = resources;
                    let of_kind = |res: &GuardDutyCoverageResource, kind: &str| {
                        res.resource_type
                            .as_deref()
                            .is_some_and(|found| normalize_token(found) == kind)
                    };
                    // A cluster left out needs the add-on management too.
                    det_has_eks = resources.iter().any(|res| of_kind(res, "eks"));
                    for (service, kind) in
                        [(left_out::SERVERS, "ec2"), (left_out::KUBERNETES, "eks")]
                    {
                        resources = source.left_out().keep(
                            &[rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE],
                            (service, region),
                            resources,
                            |res| {
                                if of_kind(res, kind) {
                                    &res.resource_id
                                } else {
                                    ""
                                }
                            },
                        );
                    }
                    if det_has_eks && !resources.iter().any(|res| of_kind(res, "eks")) {
                        other_clusters = "other ";
                    }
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
                                // It is judged also when EC2 doesn't list it as running.
                                judged = judged.saturating_add(1);
                                ec2_coverage_by_id.entry(norm_id).or_default().push(res);
                            }
                            Some("eks") => {
                                cluster_count = cluster_count.saturating_add(1);
                                record_cluster_coverage(
                                    region,
                                    "EKS",
                                    &res,
                                    &mut failures,
                                    &mut unproven,
                                    &mut info,
                                );
                            }
                            Some("ecs") => {
                                det_has_ecs_any = true;
                                if res.ecs_is_fargate {
                                    det_has_ecs_fargate = true;
                                }
                                cluster_count = cluster_count.saturating_add(1);
                                record_cluster_coverage(
                                    region,
                                    "ECS",
                                    &res,
                                    &mut failures,
                                    &mut unproven,
                                    &mut info,
                                );
                            }
                            _ => {
                                judged = judged.saturating_add(1);
                                let raw_type = res
                                    .resource_type
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("omitted");
                                let meta = format_coverage_metadata(&res);
                                match classify_coverage_health(res.coverage_status.as_deref()) {
                                    CoverageHealth::Unhealthy => failures.push(Failure::from(format!(
                                        "GuardDuty covered resource {} (type {raw_type}) reports coverageStatus=UNHEALTHY{meta}.",
                                        res.resource_id
                                    ))),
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

            judged = judged.saturating_add(cluster_count);
            let workload_scope = DetectorWorkloadScope {
                running_ec2_count,
                has_eks: det_has_eks,
                has_ecs_any: det_has_ecs_any,
                has_ecs_fargate: det_has_ecs_fargate,
                coverage_read_succeeded: det_coverage_read_succeeded,
            };
            let feature_summary = evaluate_detector_features(
                region,
                det,
                workload_scope,
                &mut failures,
                &mut unproven,
            );

            let ec2_summary = match &ec2_state {
                Some(inv) => match inv.exposure_counts {
                    Some((internet_facing, non_internet_facing)) => format!(
                        "{}running EC2: {internet_facing} internet-facing (ISM-1906), {non_internet_facing} non-internet-facing (ISM-1907)",
                        inv.other
                    ),
                    None => format!(
                        "{}running EC2: {} (load-balancer exposure unread)",
                        inv.other, inv.running_total
                    ),
                },
                None => "running EC2: unread".to_owned(),
            };
            if workload_scope.has_confirmed_workloads() {
                info.push(format!(
                    "GuardDuty detector {}: {feature_summary}; {ec2_summary}; {other_clusters}covered EKS/ECS clusters: {cluster_count}.",
                    det.id
                ));
            } else if workload_scope.confirmed_zero_workloads() {
                info.push(format!(
                    "GuardDuty detector {}: no {}running EC2 instances or EKS/ECS clusters in this Region, so runtime and network log feature requirements do not apply ({feature_summary}; {ec2_summary}; {other_clusters}covered EKS/ECS clusters: {cluster_count}).",
                    det.id,
                    ec2_state.as_ref().map_or("", |inv| inv.other)
                ));
            } else {
                info.push(format!(
                    "GuardDuty detector {}: {feature_summary}; {ec2_summary}; {other_clusters}covered EKS/ECS clusters: {cluster_count}; workload presence was not completely read.",
                    det.id
                ));
            }
        }

        if any_coverage_read_succeeded {
            match &ec2_state {
                Some(inv) => {
                    for (norm_id, (inst, exposure)) in &inv.running {
                        let exp = exposure_label(*exposure);
                        match ec2_coverage_by_id.get(norm_id) {
                            None if all_coverage_reads_succeeded => {
                                failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                    "Running EC2 instance {} ({exp}) is absent from GuardDuty ListCoverage.",
                                    inst.id
                                )));
                            }
                            None => {}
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
                                            failures.push(Failure::regional("ec2-instance", region, &inst.id, format!(
                                                "Running EC2 instance {} ({exp}) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                                inst.id
                                            )));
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
                                failures.push(Failure::regional("ec2-instance", region, &entry.resource_id, format!(
                                    "EC2 instance {} (exposure unclassified) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                    entry.resource_id
                                )));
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
                                failures.push(Failure::regional("ec2-instance", region, &entry.resource_id, format!(
                                    "EC2 instance {} (exposure unread) reports GuardDuty coverageStatus=UNHEALTHY{meta}.",
                                    entry.resource_id
                                )));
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

    not_applicable_when_nothing_left(
        regional(
            "GuardDuty Runtime Monitoring and server coverage",
            "GuardDuty GetDetector, ListCoverage, EC2 DescribeInstances and Elastic Load Balancing DescribeLoadBalancers, DescribeTargetGroups, DescribeTargetHealth",
            verdicts,
        ),
        source.left_out(),
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        judged,
    )
}
