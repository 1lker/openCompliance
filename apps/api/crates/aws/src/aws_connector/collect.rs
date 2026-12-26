//! Runs every AWS test against a [`Source`] and settles each into a contract result.
//! Anything that could not be read is a coverage gap named per call and Region, never a
//! pass.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque, btree_map::Entry},
    future::Future,
    net::IpAddr,
    time::Duration,
};

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use super::{
    PasswordStandard, REPORT_BACKOFF_BASE, REPORT_BACKOFF_MAX,
    accounts::Label,
    essential_eight_constants::normalize_token,
    essential_eight_settings::{
        CW_APP_CONTROL_PARAMETER, CW_SECURITY_LOG_GROUP_PREFIXES, CloudTrailLogProtectionInputs,
        CloudWatchLogGroupProtectionInputs, EssentialEightSettings, JudgedPayload,
        SERVER_LOG_GROUPS, to_judged_value, unreadable_judged,
    },
    identity_center_settings::{self, IdentityCenterSettings},
    rules::{self},
    source::{
        AccountSummary, AnalyzerKind, AnalyzerStatus, CallError, ConfigState, ConsolePasswords,
        CredentialReport, Ec2Instance, GuardDutyDetector, LogGroup, Page, PasswordPolicy,
        PublicAccessBlock, RecorderLastStatus, S3Bucket, Source, SsmAssociation, StandardStatus,
        Trail, TrailStatus,
    },
    untested,
};
use crate::{
    connector_contract::{
        CheckFinding, CheckResult, Collection, CollectionRun, Coverage, CoverageReason,
        FailingResource, FindingUnit, Observation, Outcome, RuleIdentity, Target, portable,
    },
    hr_roster,
    test_settings::{Settings, State},
};

mod account_security_contact;
mod bucket_transport;
mod certificates;
mod cloudfront;
mod cloudtrail_log_protection;
mod cloudwatch_log_group_protection;
mod cloudwatch_server_logs;
pub(super) mod critical;
mod ec2;
mod essential_eight;
mod essential_eight_backup;
mod flow_logs;
mod guardduty_runtime;
mod iam;
pub(super) mod identity_center;
mod instance_metadata;
mod key_rotation;
mod log_iam_guard;
mod policy;
pub(crate) mod policy_match;
mod public;
mod rds;
mod redshift;
mod security_findings_triage;
mod storage;

pub(crate) use essential_eight::cloudwatch_app_control_log_groups;
use iam::Authorizations;

pub(crate) const ELB_V2_LOAD_BALANCERS_CALL: &str = "Elastic Load Balancing DescribeLoadBalancers";
const ELB_V2_TARGET_GROUPS_CALL: &str = "Elastic Load Balancing DescribeTargetGroups";
const ELB_V2_TARGET_HEALTH_CALL: &str = "Elastic Load Balancing DescribeTargetHealth";
const ELB_CLASSIC_LOAD_BALANCERS_CALL: &str =
    "Elastic Load Balancing Classic DescribeLoadBalancers";

/// Exposure classification for a running EC2 server (`ISM-1906` internet-facing vs `ISM-1907`
/// non-internet-facing), derived from `ec2:DescribeInstances` public IP and internet-facing
/// ALB, NLB, and Classic Load Balancer targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ec2Exposure {
    InternetFacing,
    NonInternetFacing,
}

/// Resolved internet-facing load balancer targets in one AWS Region.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RegionalInternetFacingTargets {
    /// Normalized EC2 instance IDs registered behind an internet-facing ALB, NLB, or Classic LB.
    pub(crate) instance_ids: BTreeSet<String>,
    /// Canonical IP addresses registered behind an internet-facing ALB or NLB (`TargetType=ip`).
    pub(crate) ip_addresses: BTreeSet<String>,
}

/// Result of reading load-balancer exposure for one AWS Region.
#[derive(Clone, Debug, Default)]
pub(crate) struct RegionElbExposure {
    pub(crate) targets: RegionalInternetFacingTargets,
    pub(crate) gaps: Vec<Gap>,
    pub(crate) unproven: Vec<String>,
    pub(crate) read_any: bool,
}

impl RegionElbExposure {
    pub(crate) fn is_complete(&self) -> bool {
        self.gaps.is_empty() && self.unproven.is_empty()
    }
}

pub(crate) type RegionalElbExposure = BTreeMap<String, RegionElbExposure>;

fn normalize_ip_key(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(addr) => addr.to_string(),
        Err(_) => normalize_token(trimmed),
    }
}

/// Strips the account-bearing prefix from an Elastic Load Balancing ARN so gap and unproven
/// observations record only the short resource suffix.
fn short_elb_label(arn: &str) -> String {
    let trimmed = arn.trim();
    if let Some((_, rest)) = trimmed.split_once(":loadbalancer/") {
        return rest.to_owned();
    }
    if let Some((_, rest)) = trimmed.split_once(":targetgroup/") {
        return rest.to_owned();
    }
    if trimmed.starts_with("arn:") {
        let mut parts = trimmed.splitn(6, ':');
        if let (Some(_), Some(_), Some(_), Some(_), Some(_), Some(resource)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            return resource.to_owned();
        }
    }
    trimmed.to_owned()
}

/// Classifies one EC2 instance's exposure from its `public_ip` and resolved internet-facing
/// load balancer targets.
pub(crate) fn classify_ec2_exposure(
    instance: &Ec2Instance,
    targets: &RegionalInternetFacingTargets,
) -> Ec2Exposure {
    if instance.public_ip {
        return Ec2Exposure::InternetFacing;
    }
    let norm_id = normalize_token(&instance.id);
    if !norm_id.is_empty() && targets.instance_ids.contains(&norm_id) {
        return Ec2Exposure::InternetFacing;
    }
    if instance.private_ips.iter().any(|ip| {
        let key = normalize_ip_key(ip);
        !key.is_empty() && targets.ip_addresses.contains(&key)
    }) {
        return Ec2Exposure::InternetFacing;
    }
    Ec2Exposure::NonInternetFacing
}

/// Counts the running `(internet_facing, non_internet_facing)` EC2 instances of one Region that
/// nobody left out.
pub(crate) fn count_running_ec2_by_exposure(
    instances: &[Ec2Instance],
    targets: &RegionalInternetFacingTargets,
) -> (usize, usize) {
    let mut internet_facing = 0usize;
    let mut non_internet_facing = 0usize;
    for inst in instances.iter().filter(|i| i.judged()) {
        match classify_ec2_exposure(inst, targets) {
            Ec2Exposure::InternetFacing => internet_facing += 1,
            Ec2Exposure::NonInternetFacing => non_internet_facing += 1,
        }
    }
    (internet_facing, non_internet_facing)
}

/// Reads internet-facing ALB, NLB, and Classic Load Balancer targets once per Region with running
/// EC2 instances for reuse across CloudWatch server logs and GuardDuty runtime checks.
pub(crate) async fn read_elb_exposure<S: Source>(
    source: &S,
    ec2_by_region: &essential_eight::RegionalEc2,
    deadline: Instant,
) -> RegionalElbExposure {
    let mut out = RegionalElbExposure::new();
    for (region, ec2_res) in ec2_by_region {
        let Ok(instances) = ec2_res else {
            continue;
        };
        if !instances.iter().any(Ec2Instance::judged) {
            continue;
        }
        let mut entry = RegionElbExposure::default();

        match by(
            deadline,
            all_pages(|token| source.elb_v2_load_balancers(region, token)),
        )
        .await
        {
            Err(err) => entry.gaps.push(Gap::call(ELB_V2_LOAD_BALANCERS_CALL, err)),
            Ok(lbs) => {
                entry.read_any = true;
                let mut queue: VecDeque<String> = VecDeque::new();
                let mut visited_lbs: BTreeSet<String> = BTreeSet::new();
                let mut visited_tgs: BTreeSet<String> = BTreeSet::new();

                for lb in lbs {
                    let lb_type = lb.lb_type.as_deref().map(normalize_token);
                    let scheme = lb.scheme.as_deref().map(normalize_token);
                    // Gateway Load Balancers are transparent bump-in-the-wire appliances and omit
                    // Scheme in AWS responses.
                    if lb_type.as_deref() == Some("gateway")
                        && matches!(scheme.as_deref(), None | Some("") | Some("internal"))
                    {
                        continue;
                    }
                    match scheme.as_deref() {
                        Some("internal") => {}
                        Some("internet-facing") => match lb_type.as_deref() {
                            Some("application") | Some("network") => {
                                if visited_lbs.insert(lb.arn.clone()) {
                                    queue.push_back(lb.arn);
                                }
                            }
                            Some("gateway") => {}
                            _ => entry.unproven.push(format!(
                                "Elastic Load Balancing v2 load balancer {} reported unrecognized or omitted Type.",
                                lb.name
                            )),
                        },
                        _ => entry.unproven.push(format!(
                            "Elastic Load Balancing v2 load balancer {} reported unrecognized or omitted Scheme.",
                            lb.name
                        )),
                    }
                }

                while let Some(lb_arn) = queue.pop_front() {
                    let lb_label = short_elb_label(&lb_arn);
                    let tgs = match by(
                        deadline,
                        all_pages(|token| source.elb_v2_target_groups(region, &lb_arn, token)),
                    )
                    .await
                    {
                        Ok(tgs) => {
                            entry.read_any = true;
                            tgs
                        }
                        Err(err) => {
                            entry.gaps.push(Gap::call_for(
                                ELB_V2_TARGET_GROUPS_CALL,
                                &lb_label,
                                err,
                            ));
                            continue;
                        }
                    };

                    for tg in tgs {
                        if !visited_tgs.insert(tg.arn.clone()) {
                            continue;
                        }
                        let tg_label = short_elb_label(&tg.arn);
                        let target_type = tg.target_type.as_deref().map(normalize_token);
                        match target_type.as_deref() {
                            Some("lambda") => continue,
                            Some("instance") | Some("ip") | Some("alb") => {}
                            _ => {
                                entry.unproven.push(format!(
                                    "Elastic Load Balancing v2 target group {tg_label} reported unrecognized or omitted TargetType."
                                ));
                                continue;
                            }
                        }
                        let targets = match by(
                            deadline,
                            source.elb_v2_target_health(region, &tg.arn),
                        )
                        .await
                        {
                            Ok(targets) => {
                                entry.read_any = true;
                                targets
                            }
                            Err(err) => {
                                entry.gaps.push(Gap::call_for(
                                    ELB_V2_TARGET_HEALTH_CALL,
                                    &tg_label,
                                    err,
                                ));
                                continue;
                            }
                        };
                        match target_type.as_deref() {
                            Some("instance") => {
                                for target in targets {
                                    let norm = normalize_token(&target.id);
                                    if norm.is_empty() {
                                        entry.unproven.push(format!(
                                            "Elastic Load Balancing v2 target group {tg_label} returned an empty instance target ID."
                                        ));
                                    } else {
                                        entry.targets.instance_ids.insert(norm);
                                    }
                                }
                            }
                            Some("ip") => {
                                for target in targets {
                                    let norm = normalize_ip_key(&target.id);
                                    if norm.is_empty() {
                                        entry.unproven.push(format!(
                                            "Elastic Load Balancing v2 target group {tg_label} returned an empty IP target."
                                        ));
                                    } else {
                                        entry.targets.ip_addresses.insert(norm);
                                    }
                                }
                            }
                            Some("alb") => {
                                for target in targets {
                                    let alb_arn = target.id.trim();
                                    if alb_arn.is_empty() {
                                        entry.unproven.push(format!(
                                            "Elastic Load Balancing v2 target group {tg_label} returned an empty ALB target ARN."
                                        ));
                                    } else if visited_lbs.insert(alb_arn.to_owned()) {
                                        queue.push_back(alb_arn.to_owned());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        match by(
            deadline,
            all_pages(|token| source.classic_load_balancers(region, token)),
        )
        .await
        {
            Err(err) => entry
                .gaps
                .push(Gap::call(ELB_CLASSIC_LOAD_BALANCERS_CALL, err)),
            Ok(classic_lbs) => {
                entry.read_any = true;
                for clb in classic_lbs {
                    match clb.scheme.as_deref().map(normalize_token).as_deref() {
                        Some("internal") => {}
                        Some("internet-facing") => {
                            for inst_id in clb.instance_ids {
                                let norm = normalize_token(&inst_id);
                                if !norm.is_empty() {
                                    entry.targets.instance_ids.insert(norm);
                                }
                            }
                        }
                        _ => entry.unproven.push(format!(
                            "Classic Load Balancer {} reported unrecognized or omitted Scheme.",
                            clb.name
                        )),
                    }
                }
            }
        }

        out.insert(region.clone(), entry);
    }
    out
}

pub(crate) type RegionalTrails = Vec<(String, Result<Vec<Trail>, CallError>)>;
pub(crate) type TrailStatuses = BTreeMap<String, Result<TrailStatus, CallError>>;
pub(crate) type RegionalLogGroups = Vec<(String, Result<Vec<LogGroup>, CallError>)>;
pub(crate) type RegionalGuardDutyDetectors = Vec<(String, Result<Vec<String>, CallError>)>;
pub(crate) type RegionalSecurityHub = Vec<(String, Result<bool, CallError>)>;
pub(crate) type RegionalSsmAssociationsCache =
    BTreeMap<String, Result<Vec<SsmAssociation>, CallError>>;

/// Hoisted GuardDuty detector IDs per Region and `guardduty:GetDetector` details cached once per
/// unique `(region, detector_id)` for reuse across GuardDuty checks.
pub(crate) struct RegionalGuardDutyState {
    pub(crate) detectors_by_region: RegionalGuardDutyDetectors,
    /// Cached `guardduty:GetDetector` keyed by `(region, detector_id)`.
    pub(crate) detector_details: BTreeMap<(String, String), Result<GuardDutyDetector, CallError>>,
}

/// Reads CloudTrail trails once per selected Region for reuse across CloudTrail and CloudWatch
/// log-group protection checks.
pub(crate) async fn read_trails<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalTrails {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let trails = by(deadline, source.trails(region)).await;
        out.push((region.clone(), trails));
    }
    out
}

/// Reads `cloudtrail:GetTrailStatus` once per unique trail ARN across all listed Regions for reuse
/// across CloudTrail baseline and CloudTrail log-protection checks.
pub(crate) async fn read_trail_statuses<S: Source>(
    source: &S,
    trails_by_region: &RegionalTrails,
    deadline: Instant,
) -> TrailStatuses {
    let mut statuses = BTreeMap::new();
    for (region, trails_res) in trails_by_region {
        let Ok(trails) = trails_res else {
            continue;
        };
        for trail in trails {
            if statuses.contains_key(&trail.arn) {
                continue;
            }
            let status = by(deadline, source.trail_status(region, &trail.arn)).await;
            statuses.insert(trail.arn.clone(), status);
        }
    }
    statuses
}

/// Reads CloudWatch log groups once per selected Region for reuse across log-group protection,
/// application control logging, and server log forwarding checks.
pub(crate) async fn read_log_groups<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalLogGroups {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let groups = by(
            deadline,
            all_pages(|token| source.log_groups(region, token)),
        )
        .await;
        out.push((region.clone(), groups));
    }
    out
}

/// Reads GuardDuty detector IDs once per selected Region for reuse across GuardDuty checks.
pub(crate) async fn read_guardduty_detectors<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalGuardDutyDetectors {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let detectors = by(
            deadline,
            all_pages(|token| source.guardduty_detectors(region, token)),
        )
        .await;
        out.push((region.clone(), detectors));
    }
    out
}

/// Reads GuardDuty detector IDs once per selected Region and `guardduty:GetDetector` once per
/// unique `(region, detector_id)` for reuse across baseline GuardDuty, runtime coverage, and
/// timely triage checks.
pub(crate) async fn read_guardduty_state<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalGuardDutyState {
    let detectors_by_region = read_guardduty_detectors(source, regions, deadline).await;
    let mut detector_details = BTreeMap::new();
    for (region, detectors_res) in &detectors_by_region {
        let Ok(detector_ids) = detectors_res else {
            continue;
        };
        for detector_id in detector_ids {
            let key = (region.clone(), detector_id.clone());
            if detector_details.contains_key(&key) {
                continue;
            }
            let detail = by(deadline, source.guardduty_detector(region, detector_id)).await;
            detector_details.insert(key, detail);
        }
    }
    RegionalGuardDutyState {
        detectors_by_region,
        detector_details,
    }
}

/// Reads Security Hub enablement once per selected Region for reuse across baseline Security Hub,
/// unsupported runtime checks, and timely triage checks.
pub(crate) async fn read_security_hub<S: Source>(
    source: &S,
    regions: &[String],
    deadline: Instant,
) -> RegionalSecurityHub {
    let mut out = Vec::with_capacity(regions.len());
    for region in regions {
        let enabled = by(deadline, source.security_hub(region)).await;
        out.push((region.clone(), enabled));
    }
    out
}

/// Reads `s3:ListAllMyBuckets` at most once per run, memoizing the result in `cache`.
pub(crate) async fn cached_s3_buckets<'a, S: Source>(
    source: &S,
    cache: &'a mut Option<Result<Vec<S3Bucket>, CallError>>,
    deadline: Instant,
) -> &'a Result<Vec<S3Bucket>, CallError> {
    if cache.is_none() {
        let listing = by(deadline, all_pages(|token| source.s3_buckets(token))).await;
        *cache = Some(listing);
    }
    cache.as_ref().expect("s3_buckets cache populated")
}

/// Reads `ssm:ListAssociations` at most once per Region per run, memoizing the result in `cache`.
pub(crate) async fn cached_ssm_associations<'a, S: Source>(
    source: &S,
    cache: &'a mut RegionalSsmAssociationsCache,
    region: &str,
    deadline: Instant,
) -> &'a Result<Vec<SsmAssociation>, CallError> {
    match cache.entry(region.to_owned()) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => {
            let listing = by(
                deadline,
                all_pages(|token| source.ssm_associations(region, token)),
            )
            .await;
            entry.insert(listing)
        }
    }
}

const COLLECTOR_VERSION: &str = "aws-collector@1";
/// The AWS Config service-linked role every recorder must use while the role check is on.
const CONFIG_SERVICE_LINKED_ROLE: &str =
    ":role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig";
/// The research's sourced default for `includeConfigServiceLinkedRoleCheck`.
const INCLUDE_CONFIG_SERVICE_LINKED_ROLE_CHECK: bool = true;

/// How much one sentence of a fact matters when its result is too large to export: a result
/// leaves out what it can spare first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Weight {
    /// A resource that fails the test.
    Failure,
    /// A resource the test cannot judge.
    Unproven,
    /// A read that left a gap.
    Gap,
    /// Informational per-resource provenance kept when space allows and trimmed first.
    Info,
}

/// Keep full provider identifiers out of receipts when observations use only the suffix.
pub(super) fn resource_digest(id: &str) -> String {
    use sha2::{Digest, Sha256};
    open_compliance_core::canonical_json::hex_lower(Sha256::digest(id.as_bytes()))
}

/// One failure a test found: what fails and, when it is one resource, which one, so an
/// exception can accept that resource alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    resource: Option<FailingResource>,
    text: String,
}

impl Failure {
    // Names and many AWS IDs are unique only within a Region.
    fn regional(kind: &str, region: &str, id: &str, text: String) -> Self {
        if id.trim().is_empty() {
            return Self::from(text);
        }
        Self::of(
            format!("{kind}/{region}/{id}"),
            format!("{id} ({region})"),
            text,
        )
    }

    /// A failure of the resource `id` (an ARN, or a name unique in the account), called `name`.
    pub(crate) fn of(
        id: impl Into<String>,
        name: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            resource: Some(FailingResource::new(id, name)),
            text: text.into(),
        }
    }
}

/// A failure that names no resource: an exception can accept it only with its whole test.
impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self {
            resource: None,
            text,
        }
    }
}

/// One sentence of a fact that lists what a Region held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sentence {
    weight: Weight,
    /// For a failure, the resource that fails, when it names one.
    resource: Option<FailingResource>,
    /// For a read that left a gap, the call that could not be read and why: a call refused, one
    /// limited and one whose answer could not be read are three calls that failed.
    call: Option<(String, CoverageReason)>,
    text: String,
}

/// One recorded fact before it gets its observation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fact {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) source: String,
    /// For a fact that lists what a Region held, one sentence for each resource or read, which
    /// `detail` joins; empty for any other fact.
    pub(crate) sentences: Vec<Sentence>,
}

fn fact(
    key: impl Into<String>,
    label: impl Into<String>,
    detail: impl Into<String>,
    source: impl Into<String>,
) -> Fact {
    Fact {
        key: key.into(),
        label: label.into(),
        detail: detail.into(),
        source: source.into(),
        sentences: Vec::new(),
    }
}

/// What one test concluded before the coverage rule settles it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Evaluation {
    pub(crate) outcome: Outcome,
    pub(crate) coverage: Coverage,
    pub(crate) facts: Vec<Fact>,
    /// Regions this test could not read.
    pub(crate) unread: Vec<String>,
    /// Resolved workspace test settings recorded on judged `@2` rules.
    pub(crate) settings: Option<Settings>,
    /// Setting parameter keys that blocked this rule's verdict when `setting_not_set` is recorded.
    pub(crate) blocking_settings: Vec<&'static str>,
    /// Compact judged inputs recorded on judged `@2` rules for offline replay.
    pub(crate) judged: Option<serde_json::Value>,
    finding: Option<CheckFinding>,
    /// Every resource a failed test failed on; `None` when any failure names no resource or any
    /// part could not be judged.
    pub(crate) failing_resources: Option<Vec<FailingResource>>,
    /// What the test did not judge although it still exists, as failing resources are named or the
    /// leading part of such names; never recorded as evidence.
    pub(crate) passed_over: Vec<String>,
    /// What the account's reads say about its organization's Identity Center; only on the three
    /// Identity Center tests, and never recorded.
    pub(crate) organization: Option<identity_center::OrganizationView>,
}

impl Evaluation {
    /// Puts what the test left out before what it found.
    pub(crate) fn left_out(&mut self, detail: String) {
        self.facts.insert(
            0,
            fact(
                "left-out-of-test",
                "Left out of this test",
                detail,
                "Asset inventory",
            ),
        );
    }

    /// A partial read can still prove a failure. Keep its named items independent of
    /// the exhaustive exception list, which is deliberately cleared on coverage gaps.
    fn item_finding(&self) -> Option<CheckFinding> {
        let named = self
            .facts
            .iter()
            .flat_map(|fact| &fact.sentences)
            .filter(|part| part.weight == Weight::Failure)
            .filter_map(|part| part.resource.as_ref());
        CheckFinding::resources(
            self.failing_resources
                .iter()
                .flatten()
                .chain(named)
                .filter(|item| displayable(item)),
        )
    }

    /// These checks judge account facts after the regional reads. Include both sets of
    /// failures, or neither if a gap or an unnamed failure prevents a complete list.
    fn resources_from_facts(&mut self, complete: bool) {
        if self.outcome != Outcome::Failed || !complete || self.coverage != Coverage::complete() {
            self.failing_resources = None;
            return;
        }
        self.failing_resources = self
            .facts
            .iter()
            .flat_map(|fact| &fact.sentences)
            .filter(|s| matches!(s.weight, Weight::Failure | Weight::Unproven))
            .map(|s| s.resource.clone())
            .collect();
    }

    pub(crate) fn account(outcome: Outcome, facts: Vec<Fact>) -> Self {
        Self {
            outcome,
            coverage: Coverage::complete(),
            facts,
            unread: Vec::new(),
            settings: None,
            blocking_settings: Vec::new(),
            organization: None,
            judged: None,
            finding: None,
            failing_resources: None,
            passed_over: Vec::new(),
        }
    }

    pub(crate) fn with_judging(mut self, settings: Settings, judged: serde_json::Value) -> Self {
        self.settings = Some(settings);
        self.judged = Some(judged);
        self
    }

    /// Marks coverage as incomplete because one or more required test settings are not set.
    pub(crate) fn setting_not_set(
        mut self,
        observed_any: bool,
        keys: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        let observed = observed_any
            && self.coverage.state() != crate::connector_contract::CoverageState::Unknown;
        self.coverage = self.coverage.and(observed, CoverageReason::SettingNotSet);
        for key in keys {
            if !self.blocking_settings.contains(&key) {
                self.blocking_settings.push(key);
            }
        }
        self
    }

    fn unreadable(call: &str, error: CallError) -> Self {
        Self {
            outcome: Outcome::InsufficientEvidence,
            coverage: Coverage::interrupted(false, error.reason()),
            facts: vec![fact(
                "call-failed",
                "Call that could not be read",
                format!("{call} {}.", error.describe()),
                call,
            )],
            unread: Vec::new(),
            settings: None,
            blocking_settings: Vec::new(),
            organization: None,
            judged: None,
            finding: None,
            failing_resources: None,
            passed_over: Vec::new(),
        }
    }

    pub(crate) fn unreadable_for(
        rule_id: &str,
        call: &str,
        error: CallError,
        essential_eight: &EssentialEightSettings,
        identity_center: &IdentityCenterSettings,
    ) -> Self {
        let mut eval = Self::unreadable(call, error);
        if let Some(rule_settings) = essential_eight.for_rule(rule_id)
            && let Some(judged) = unreadable_judged(rule_id, call)
        {
            eval = eval.with_judging(rule_settings.clone(), judged);
        } else if let Some(rule_settings) = identity_center.for_rule(rule_id)
            && let Some(judged) = identity_center_settings::unreadable_judged(rule_id)
        {
            eval = eval.with_judging(rule_settings.clone(), judged);
        }
        eval
    }
}

/// A read of one Region that returned no usable answer, or an answer the test cannot read:
/// its coverage reason, and the sentence that names the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Gap {
    reason: CoverageReason,
    /// The call that could not be read, the same for every resource it was read for.
    call: String,
    detail: String,
}

impl Gap {
    /// A call that returned no usable answer.
    pub(crate) fn call(call: &str, error: CallError) -> Self {
        Self {
            reason: error.reason(),
            call: call.to_owned(),
            detail: format!("{call} {}.", error.describe()),
        }
    }

    /// A call for one resource of many that returned no usable answer.
    pub(crate) fn call_for(call: &str, subject: &str, error: CallError) -> Self {
        Self {
            reason: error.reason(),
            call: call.to_owned(),
            detail: format!("{call} for {subject} {}.", error.describe()),
        }
    }

    /// A call that answered with a value the test cannot read; `detail` names the call.
    pub(crate) fn unreadable(detail: String) -> Self {
        Self {
            reason: CallError::Unavailable.reason(),
            call: detail.clone(),
            detail,
        }
    }

    /// A call for one resource of many that answered with a value the test cannot read;
    /// `detail` names the call.
    pub(crate) fn unreadable_for(call: &str, detail: String) -> Self {
        Self {
            reason: CallError::Unavailable.reason(),
            call: call.to_owned(),
            detail,
        }
    }
}

/// The verdict of a per-Region test in one Region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegionVerdict {
    Pass(String),
    /// The Region was read in full and holds nothing this test judges. When every Region is
    /// empty the test does not apply: Not applicable, not a pass.
    Empty(String),
    Fail(String),
    Insufficient(String),
    Unread(CallError, String),
    /// What the reads of a Region found: the resources that fail, the ones the test cannot
    /// judge and the reads that left gaps, any of which can stand next to the others, each
    /// as one sentence. `read` says whether any read of the Region answered.
    Findings {
        failures: Vec<Failure>,
        unproven: Vec<String>,
        read: bool,
        gaps: Vec<Gap>,
    },
    /// Like [`RegionVerdict::Findings`], plus informational sentences (such as per-server
    /// lifecycle provenance) kept in the Region observation and trimmed first if oversized.
    Detailed {
        failures: Vec<Failure>,
        unproven: Vec<String>,
        read: bool,
        gaps: Vec<Gap>,
        info: Vec<String>,
    },
}

impl RegionVerdict {
    /// The verdict of a Region that was read: each failure stands next to any gap, and a gap is
    /// never a pass. `passes` is the sentence of a Region with neither.
    fn found(failures: Vec<Failure>, gaps: Vec<Gap>, passes: String) -> Self {
        if failures.is_empty() && gaps.is_empty() {
            Self::Pass(passes)
        } else {
            Self::Findings {
                failures,
                unproven: Vec::new(),
                read: true,
                gaps,
            }
        }
    }
}

/// What one Region's findings add to a test's result.
struct Listed {
    failed: bool,
    unproven: bool,
    /// The coverage reason of each read that left a gap.
    gaps: Vec<CoverageReason>,
    /// One sentence for each finding, failures first.
    sentences: Vec<Sentence>,
}

impl Listed {
    fn new(failures: Vec<Failure>, unproven: Vec<String>, gaps: Vec<Gap>) -> Self {
        Self::with_info(failures, unproven, gaps, Vec::new())
    }

    /// The resources its failures name; `None` when any failure names none, or when any part could not be
    /// judged: a resource-scoped exception must never hide a resource nobody could judge.
    fn resources(&self) -> Option<Vec<FailingResource>> {
        if self.unproven {
            return None;
        }
        self.sentences
            .iter()
            .filter(|sentence| sentence.weight == Weight::Failure)
            .map(|sentence| sentence.resource.clone())
            .collect()
    }

    fn with_info(
        failures: Vec<Failure>,
        unproven: Vec<String>,
        gaps: Vec<Gap>,
        info: Vec<String>,
    ) -> Self {
        Self {
            failed: !failures.is_empty(),
            unproven: !unproven.is_empty(),
            gaps: gaps.iter().map(|gap| gap.reason).collect(),
            sentences: failures
                .into_iter()
                .map(|failure| Sentence {
                    weight: Weight::Failure,
                    resource: failure.resource,
                    call: None,
                    text: failure.text,
                })
                .chain(unproven.into_iter().map(|text| Sentence {
                    weight: Weight::Unproven,
                    resource: None,
                    call: None,
                    text,
                }))
                .chain(gaps.into_iter().map(|gap| Sentence {
                    weight: Weight::Gap,
                    resource: None,
                    call: Some((gap.call, gap.reason)),
                    text: gap.detail,
                }))
                .chain(info.into_iter().map(|text| Sentence {
                    weight: Weight::Info,
                    resource: None,
                    call: None,
                    text,
                }))
                .collect(),
        }
    }
}

/// A Region that passed only because it holds none of what the test judges is empty.
fn empty_or(verdict: RegionVerdict, none_listed: bool) -> RegionVerdict {
    match verdict {
        RegionVerdict::Pass(detail) if none_listed => RegionVerdict::Empty(detail),
        verdict => verdict,
    }
}

/// [`empty_or`] with its own sentence for the empty Region.
fn empty_as(verdict: RegionVerdict, none_listed: bool, detail: String) -> RegionVerdict {
    match verdict {
        RegionVerdict::Pass(_) if none_listed => RegionVerdict::Empty(detail),
        verdict => verdict,
    }
}

fn regional(label: &str, source: &str, verdicts: Vec<(String, RegionVerdict)>) -> Evaluation {
    let read_any = verdicts.iter().any(|(_, verdict)| match verdict {
        RegionVerdict::Unread(..) => false,
        RegionVerdict::Findings { read, .. } | RegionVerdict::Detailed { read, .. } => *read,
        _ => true,
    });
    let all_empty = !verdicts.is_empty()
        && verdicts
            .iter()
            .all(|(_, verdict)| matches!(verdict, RegionVerdict::Empty(_)));
    let mut coverage = Coverage::complete();
    let mut outcome = if verdicts.is_empty() {
        Outcome::InsufficientEvidence
    } else if all_empty {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    };
    let mut facts = Vec::new();
    let mut unread = Vec::new();
    // The resources every Region's failures name; `None` once a failure names none or any part
    // could not be judged.
    let mut resources = Some(Vec::new());
    let total = verdicts.len();
    let mut failed = Vec::new();
    let mut uncertain = Vec::new();
    for (region, verdict) in verdicts {
        let (detail, listed) = match verdict {
            RegionVerdict::Pass(detail) | RegionVerdict::Empty(detail) => (detail, None),
            RegionVerdict::Fail(detail) => {
                failed.push(region.clone());
                outcome = Outcome::Failed;
                resources = None;
                (detail, None)
            }
            RegionVerdict::Insufficient(detail) => {
                uncertain.push(region.clone());
                if outcome == Outcome::Passed {
                    outcome = Outcome::InsufficientEvidence;
                }
                resources = None;
                (detail, None)
            }
            RegionVerdict::Unread(error, call) => {
                uncertain.push(region.clone());
                coverage = coverage.and(read_any, error.reason());
                unread.push(region.clone());
                (format!("{call} {}.", error.describe()), None)
            }
            RegionVerdict::Findings {
                failures,
                unproven,
                gaps,
                ..
            } => (String::new(), Some(Listed::new(failures, unproven, gaps))),
            RegionVerdict::Detailed {
                failures,
                unproven,
                gaps,
                info,
                ..
            } => (
                String::new(),
                Some(Listed::with_info(failures, unproven, gaps, info)),
            ),
        };
        let (detail, sentences) = match listed {
            None => (detail, Vec::new()),
            Some(listed) => {
                if listed.unproven {
                    resources = None;
                }
                if listed.failed {
                    failed.push(region.clone());
                } else if listed.unproven || !listed.gaps.is_empty() {
                    uncertain.push(region.clone());
                }
                if listed.failed {
                    outcome = Outcome::Failed;
                    resources = resources.zip(listed.resources()).map(|(mut all, named)| {
                        all.extend(named);
                        all
                    });
                } else if listed.unproven && outcome == Outcome::Passed {
                    outcome = Outcome::InsufficientEvidence;
                }
                for reason in &listed.gaps {
                    coverage = coverage.and(read_any, *reason);
                }
                if !listed.gaps.is_empty() {
                    unread.push(region.clone());
                }
                let detail = listed
                    .sentences
                    .iter()
                    .map(|sentence| sentence.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                (detail, listed.sentences)
            }
        };
        facts.push(Fact {
            sentences,
            ..fact(
                format!("region-{region}"),
                format!("{label} in {region}"),
                detail,
                format!("{source}, {region}"),
            )
        });
    }
    Evaluation {
        finding: Some(CheckFinding::new(
            FindingUnit::Region,
            total,
            if failed.is_empty() {
                &uncertain
            } else {
                &failed
            },
        )),
        failing_resources: resources.filter(|_| outcome == Outcome::Failed && unread.is_empty()),
        passed_over: Vec::new(),
        outcome,
        coverage,
        facts,
        unread,
        settings: None,
        blocking_settings: Vec::new(),
        organization: None,
        judged: None,
    }
}

/// Reads a listing to its last page. A page that fails after the first is a paging gap; a
/// token that repeats ends the listing as a gap instead of looping.
pub(crate) async fn all_pages<T, F, Fut>(mut call: F) -> Result<Vec<T>, CallError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = Result<Page<T>, CallError>>,
{
    let mut items = Vec::new();
    let mut token = None;
    let mut seen = Vec::new();
    loop {
        let page = call(token.clone()).await?;
        items.extend(page.items);
        match page.next {
            None => return Ok(items),
            Some(next) if seen.contains(&next) => return Err(CallError::Unavailable),
            Some(next) => {
                seen.push(next.clone());
                token = Some(next);
            }
        }
    }
}

/// Account-scoped evaluation built from prioritized sentences so [`recorded`] can trim large
/// finding lists to fit within the portable export limit while preserving every distinct gap call.
#[allow(clippy::too_many_arguments)]
fn account_findings(
    key: &str,
    label: &str,
    source: &str,
    read_any: bool,
    failures: Vec<Failure>,
    unproven: Vec<String>,
    gaps: Vec<Gap>,
    passes: String,
) -> Evaluation {
    if failures.is_empty() && unproven.is_empty() && gaps.is_empty() {
        return Evaluation::account(Outcome::Passed, vec![fact(key, label, passes, source)]);
    }
    let listed = Listed::new(failures, unproven, gaps);
    let outcome = if listed.failed {
        Outcome::Failed
    } else {
        Outcome::InsufficientEvidence
    };
    let mut coverage = Coverage::complete();
    for reason in &listed.gaps {
        coverage = coverage.and(read_any, *reason);
    }
    let detail = listed
        .sentences
        .iter()
        .map(|sentence| sentence.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Evaluation {
        finding: None,
        failing_resources: listed.resources().filter(|_| outcome == Outcome::Failed),
        passed_over: Vec::new(),
        outcome,
        coverage,
        facts: vec![Fact {
            sentences: listed.sentences,
            ..fact(key, label, detail, source)
        }],
        unread: Vec::new(),
        settings: None,
        blocking_settings: Vec::new(),
        organization: None,
        judged: None,
    }
}

pub(crate) fn s3_public_access_from_read(
    read: &Result<Option<PublicAccessBlock>, CallError>,
) -> Evaluation {
    const CALL: &str = "S3 Control GetPublicAccessBlock";
    match read {
        Err(error) => Evaluation::unreadable(CALL, *error),
        Ok(None) => Evaluation::account(
            Outcome::Failed,
            vec![fact(
                "public-access-block",
                "Account Block Public Access",
                "The account has no Block Public Access configuration.",
                CALL,
            )],
        ),
        Ok(Some(block)) => {
            let settings = [
                ("Block public ACLs", block.block_public_acls),
                ("Ignore public ACLs", block.ignore_public_acls),
                ("Block public policies", block.block_public_policy),
                ("Restrict public buckets", block.restrict_public_buckets),
            ];
            let detail = settings
                .iter()
                .map(|(name, on)| format!("{name}: {}", if *on { "on" } else { "off" }))
                .collect::<Vec<_>>()
                .join(". ");
            let outcome = if settings.iter().all(|(_, on)| *on) {
                Outcome::Passed
            } else {
                Outcome::Failed
            };
            Evaluation::account(
                outcome,
                vec![fact(
                    "public-access-block",
                    "Account Block Public Access",
                    format!("{detail}."),
                    CALL,
                )],
            )
        }
    }
}

/// The status and selectors of one trail, read once however many Regions list it.
#[derive(Clone, Debug)]
struct TrailFacts {
    trail: Trail,
    read: Result<(TrailStatus, bool), (CallError, &'static str)>,
}

impl TrailFacts {
    fn resource(&self) -> FailingResource {
        FailingResource::new(
            format!("trail/{}", self.trail.arn),
            format!("{} ({})", self.trail.name, self.trail.home_region),
        )
    }

    fn covering(&self) -> bool {
        matches!(&self.read, Ok((status, all)) if status.logging && status.delivery_error.is_none() && *all)
    }

    fn describe(&self) -> String {
        let name = format!("{} ({})", self.trail.name, self.trail.home_region);
        match &self.read {
            Err((error, call)) => format!("{name}: {call} {}", error.describe()),
            Ok((status, all)) => {
                let mut parts = vec![if status.logging {
                    "logging".to_owned()
                } else {
                    "stopped".to_owned()
                }];
                if let Some(error) = &status.delivery_error {
                    parts.push(format!("delivery failing ({error})"));
                }
                parts.push(if *all {
                    "records read and write management events".to_owned()
                } else {
                    "does not record all read and write management events".to_owned()
                });
                if self.trail.multi_region {
                    parts.push("multi-Region".to_owned());
                }
                format!("{name}: {}", parts.join(", "))
            }
        }
    }
}

pub(crate) async fn cloudtrail_from_reads<S: Source>(
    source: &S,
    trails_by_region: &RegionalTrails,
    trail_statuses: &TrailStatuses,
    deadline: Instant,
) -> Evaluation {
    const LIST: &str = "CloudTrail DescribeTrails";
    const SOURCE: &str = "AWS CloudTrail DescribeTrails, GetTrailStatus and GetEventSelectors";
    let mut listed: Vec<(String, Result<Vec<String>, CallError>)> =
        Vec::with_capacity(trails_by_region.len());
    let mut trails: BTreeMap<String, TrailFacts> = BTreeMap::new();
    for (region, trails_res) in trails_by_region {
        match trails_res {
            Err(error) => listed.push((region.clone(), Err(*error))),
            Ok(found) => {
                let mut arns = Vec::with_capacity(found.len());
                for trail in found {
                    arns.push(trail.arn.clone());
                    if trails.contains_key(&trail.arn) {
                        continue;
                    }
                    let read = match trail_statuses.get(&trail.arn) {
                        Some(Err(error)) => Err((*error, "CloudTrail GetTrailStatus")),
                        Some(Ok(status)) => {
                            match by(deadline, source.management_events(region, &trail.arn)).await {
                                Err(error) => Err((error, "CloudTrail GetEventSelectors")),
                                Ok(events) => Ok((status.clone(), events.all_read_write)),
                            }
                        }
                        None => Err((CallError::Unavailable, "CloudTrail GetTrailStatus")),
                    };
                    trails.insert(
                        trail.arn.clone(),
                        TrailFacts {
                            trail: trail.clone(),
                            read,
                        },
                    );
                }
                listed.push((region.clone(), Ok(arns)));
            }
        }
    }
    let mut failing_trails = Vec::new();
    let mut named = trails.values().all(|trail| trail.read.is_ok());
    let verdicts = listed
        .into_iter()
        .map(|(region, arns)| {
            let verdict = match arns {
                Err(error) => RegionVerdict::Unread(error, LIST.to_owned()),
                Ok(arns) => {
                    let facts: Vec<&TrailFacts> =
                        arns.iter().filter_map(|arn| trails.get(arn)).collect();
                    let unread = facts.iter().find_map(|trail| trail.read.as_ref().err());
                    if facts.iter().any(|trail| trail.covering()) {
                        RegionVerdict::Pass(
                            facts
                                .iter()
                                .map(|trail| trail.describe())
                                .collect::<Vec<_>>()
                                .join(". "),
                        )
                    } else if let Some((error, call)) = unread {
                        RegionVerdict::Unread(*error, (*call).to_owned())
                    } else if facts.is_empty() {
                        named = false;
                        RegionVerdict::Fail("No trail covers this Region.".to_owned())
                    } else {
                        failing_trails.extend(facts.iter().map(|trail| trail.resource()));
                        RegionVerdict::Fail(format!(
                            "No covering trail is logging without a delivery error. {}.",
                            facts
                                .iter()
                                .map(|trail| trail.describe())
                                .collect::<Vec<_>>()
                                .join(". ")
                        ))
                    }
                }
            };
            (region, verdict)
        })
        .collect();
    let mut evaluation = regional("CloudTrail", SOURCE, verdicts);
    let multi_region: Vec<&TrailFacts> = trails
        .values()
        .filter(|trail| trail.trail.multi_region)
        .collect();
    let account_trail = multi_region.iter().any(|trail| trail.covering());
    let unread_multi_region = multi_region.iter().any(|trail| trail.read.is_err());
    evaluation.facts.push(fact(
        "multi-region-trail",
        "Multi-Region trail",
        if account_trail {
            "A multi-Region trail is logging read and write management events with no delivery error.".to_owned()
        } else if multi_region.is_empty() {
            "No multi-Region trail exists.".to_owned()
        } else {
            format!(
                "No multi-Region trail is logging read and write management events without a delivery error. {}.",
                multi_region
                    .iter()
                    .map(|trail| trail.describe())
                    .collect::<Vec<_>>()
                    .join(". ")
            )
        },
        SOURCE,
    ));
    if !account_trail {
        if unread_multi_region || !evaluation.unread.is_empty() {
            if evaluation.outcome == Outcome::Passed {
                evaluation.outcome = Outcome::InsufficientEvidence;
            }
        } else {
            evaluation.outcome = Outcome::Failed;
            named &= !multi_region.is_empty();
            failing_trails.extend(multi_region.iter().map(|trail| trail.resource()));
        }
    }
    if named && evaluation.outcome == Outcome::Failed && evaluation.unread.is_empty() {
        evaluation.failing_resources = Some(failing_trails);
    }
    evaluation
}

/// The credential report, account summary and authorization details, read once for the IAM
/// tests that use them.
pub(crate) struct IamFacts {
    /// The report, or why it could not be read and the call that failed.
    report: Result<CredentialReport, (CallError, &'static str)>,
    summary: Result<AccountSummary, CallError>,
    authorization: Result<Authorizations, CallError>,
}

/// The wait before the next check of the credential report, by the AWS SDKs' documented
/// backoff: random(0, 1) times the smaller of the maximum and the base doubled per retry.
fn report_backoff(retry: u32) -> Duration {
    let ceiling = REPORT_BACKOFF_BASE
        .checked_mul(2_u32.saturating_pow(retry))
        .map_or(REPORT_BACKOFF_MAX, |delay| delay.min(REPORT_BACKOFF_MAX));
    let fraction = getrandom::u32().map_or(1.0, |value| f64::from(value) / f64::from(u32::MAX));
    ceiling.mul_f64(fraction)
}

/// Reads the credential report requested at the start of the run. While IAM is still
/// generating it, checks again after each backoff, and stops when the report is complete, a
/// check does not answer by the run's deadline, or the next wait would end past it. An error
/// names the call that failed: the request, or the read.
pub(crate) async fn report_when_ready<S: Source>(
    source: &S,
    requested: Result<bool, CallError>,
    deadline: Instant,
) -> Result<CredentialReport, (CallError, &'static str)> {
    requested.map_err(|error| (error, GENERATE_REPORT))?;
    let mut retry = 0;
    loop {
        match by(deadline, source.credential_report()).await {
            Err(CallError::NotReady) => {}
            done => return done.map_err(|error| (error, REPORT)),
        }
        retry += 1;
        let delay = report_backoff(retry);
        if source.now() + delay >= deadline {
            return Err((CallError::NotReady, REPORT));
        }
        source.pause(delay).await;
    }
}

const GENERATE_REPORT: &str = "IAM GenerateCredentialReport";
const REPORT: &str = "IAM GetCredentialReport";
const SUMMARY: &str = "IAM GetAccountSummary";

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

pub(crate) fn root_mfa(facts: &IamFacts) -> Evaluation {
    let report = match &facts.report {
        Err((error, call)) => return Evaluation::unreadable(call, *error),
        Ok(report) => report,
    };
    let summary = match &facts.summary {
        Err(error) => return Evaluation::unreadable(SUMMARY, *error),
        Ok(summary) => summary,
    };
    let root = report.root;
    let keys = root.access_key_1_active || root.access_key_2_active;
    let detail = format!(
        "Password enabled: {}. MFA active: {}. Active access key: {}. Account summary MFA enabled: {}.",
        yes_no(root.password_enabled),
        yes_no(root.mfa_active),
        yes_no(keys),
        summary.mfa_enabled.map_or("not reported", yes_no),
    );
    let facts = vec![fact(
        "root-user",
        "Root user",
        detail,
        format!("{REPORT} and {SUMMARY}"),
    )];
    let outcome = if summary
        .mfa_enabled
        .is_some_and(|enabled| enabled != root.mfa_active)
    {
        Outcome::InsufficientEvidence
    } else if root.mfa_active || (!root.password_enabled && !keys) {
        Outcome::Passed
    } else {
        Outcome::Failed
    };
    Evaluation::account(outcome, facts)
}

pub(crate) fn root_access_keys(facts: &IamFacts) -> Evaluation {
    let report = match &facts.report {
        Err((error, call)) => return Evaluation::unreadable(call, *error),
        Ok(report) => report,
    };
    let summary = match &facts.summary {
        Err(error) => return Evaluation::unreadable(SUMMARY, *error),
        Ok(summary) => summary,
    };
    let root = report.root;
    let keys = root.access_key_1_active || root.access_key_2_active;
    let detail = format!(
        "Access key 1 active: {}. Access key 2 active: {}. Account summary access keys present: {}.",
        yes_no(root.access_key_1_active),
        yes_no(root.access_key_2_active),
        summary.access_keys_present.map_or("not reported", yes_no),
    );
    let facts = vec![fact(
        "root-access-keys",
        "Root user access keys",
        detail,
        format!("{REPORT} and {SUMMARY}"),
    )];
    let outcome = if summary
        .access_keys_present
        .is_some_and(|present| present != keys)
    {
        Outcome::InsufficientEvidence
    } else if keys {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    Evaluation::account(outcome, facts)
}

pub(crate) fn password_policy(
    policy: Result<Option<PasswordPolicy>, CallError>,
    facts: &IamFacts,
    standard: &PasswordStandard,
) -> Evaluation {
    const CALL: &str = "IAM GetAccountPasswordPolicy";
    let report = match &facts.report {
        Err((error, call)) => return Evaluation::unreadable(call, *error),
        Ok(report) => report,
    };
    let policy = match policy {
        Err(error) => return Evaluation::unreadable(CALL, error),
        Ok(policy) => policy,
    };
    let compared = format!(
        "Compared with: all four character classes, length at least {}, last {} passwords not reused, expiry within {} days.",
        standard.minimum_length, standard.reuse_prevention, standard.max_age_days
    );
    match report.console_passwords {
        ConsolePasswords::Present => {}
        ConsolePasswords::Absent => {
            return Evaluation::account(
                Outcome::NotApplicable,
                vec![fact(
                    "password-policy",
                    "Account password policy",
                    "No IAM user has a console password.",
                    REPORT,
                )],
            );
        }
        ConsolePasswords::Unknown => {
            return Evaluation {
                outcome: Outcome::InsufficientEvidence,
                coverage: Coverage::interrupted(true, CallError::Unavailable.reason()),
                facts: vec![fact(
                    "console-passwords",
                    "IAM users with a console password",
                    "A user's row in the credential report could not be read, so whether any IAM user has a console password is unknown.",
                    REPORT,
                )],
                unread: Vec::new(),
                settings: None,
                blocking_settings: Vec::new(),
                organization: None,
                judged: None,
                finding: None,
                failing_resources: None,
                passed_over: Vec::new(),
            };
        }
    }
    let Some(policy) = policy else {
        return Evaluation::account(
            Outcome::Failed,
            vec![fact(
                "password-policy",
                "Account password policy",
                format!("The account has no password policy. {compared}"),
                CALL,
            )],
        );
    };
    let number = |value: Option<i32>| value.map_or_else(|| "not set".to_owned(), |v| v.to_string());
    // The parts below the standard, each with the value it has and the one it needs. None left: it meets it.
    let mut below = Vec::new();
    for (required, characters) in [
        (policy.require_uppercase, "uppercase letters"),
        (policy.require_lowercase, "lowercase letters"),
        (policy.require_symbols, "symbols"),
        (policy.require_numbers, "numbers"),
    ] {
        if !required {
            below.push(format!("{characters} not required"));
        }
    }
    if policy
        .minimum_length
        .is_none_or(|length| length < standard.minimum_length)
    {
        below.push(format!(
            "minimum length {} (at least {})",
            number(policy.minimum_length),
            standard.minimum_length
        ));
    }
    if policy
        .reuse_prevention
        .is_none_or(|count| count < standard.reuse_prevention)
    {
        below.push(format!(
            "passwords remembered {} (at least {})",
            number(policy.reuse_prevention),
            standard.reuse_prevention
        ));
    }
    if policy
        .max_age_days
        .is_none_or(|days| days > standard.max_age_days)
    {
        below.push(format!(
            "maximum age in days {} (at most {})",
            number(policy.max_age_days),
            standard.max_age_days
        ));
    }
    let meets = below.is_empty();
    let opening = if meets {
        String::new()
    } else {
        format!("Below the standard: {}. ", below.join(", "))
    };
    let detail = format!(
        "{opening}Uppercase: {}. Lowercase: {}. Symbols: {}. Numbers: {}. Minimum length: {}. Passwords remembered: {}. Maximum age in days: {}. {compared}",
        yes_no(policy.require_uppercase),
        yes_no(policy.require_lowercase),
        yes_no(policy.require_symbols),
        yes_no(policy.require_numbers),
        number(policy.minimum_length),
        number(policy.reuse_prevention),
        number(policy.max_age_days),
    );
    Evaluation::account(
        if meets {
            Outcome::Passed
        } else {
            Outcome::Failed
        },
        vec![fact(
            "password-policy",
            "Account password policy",
            detail,
            CALL,
        )],
    )
}

pub(crate) fn guardduty_from_reads(state: &RegionalGuardDutyState) -> Evaluation {
    let mut verdicts = Vec::with_capacity(state.detectors_by_region.len());
    for (region, detectors_res) in &state.detectors_by_region {
        let verdict = match detectors_res {
            Err(error) => RegionVerdict::Unread(*error, "GuardDuty ListDetectors".to_owned()),
            Ok(detectors) if detectors.is_empty() => {
                RegionVerdict::Insufficient("GuardDuty has no detector in this Region.".to_owned())
            }
            Ok(detectors) => {
                let mut enabled = None;
                let mut failed = None;
                for detector in detectors {
                    match state
                        .detector_details
                        .get(&(region.clone(), detector.clone()))
                    {
                        Some(Ok(det))
                            if det
                                .status
                                .as_deref()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case("ENABLED")) =>
                        {
                            enabled = Some(detector.as_str());
                            break;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(error)) => failed = Some(*error),
                        None => failed = Some(CallError::Unavailable),
                    }
                }
                match (enabled, failed) {
                    (Some(_), _) => RegionVerdict::Pass("GuardDuty is enabled.".to_owned()),
                    (None, Some(error)) => {
                        RegionVerdict::Unread(error, "GuardDuty GetDetector".to_owned())
                    }
                    (None, None) => RegionVerdict::Insufficient(
                        "Every GuardDuty detector in this Region is disabled.".to_owned(),
                    ),
                }
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "GuardDuty",
        "Amazon GuardDuty ListDetectors and GetDetector",
        verdicts,
    )
}

pub(crate) async fn ebs_encryption<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let verdict = match source.ebs_encryption_by_default(region).await {
            Err(error) => RegionVerdict::Unread(error, "EC2 GetEbsEncryptionByDefault".to_owned()),
            Ok(true) => RegionVerdict::Pass("EBS encryption by default is on.".to_owned()),
            Ok(false) => RegionVerdict::Fail("EBS encryption by default is off.".to_owned()),
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "EBS encryption by default",
        "Amazon EC2 GetEbsEncryptionByDefault",
        verdicts,
    )
}

pub(crate) async fn access_analyzer<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let verdict = match all_pages(|token| source.analyzers(region, token)).await {
            Err(error) => {
                RegionVerdict::Unread(error, "IAM Access Analyzer ListAnalyzers".to_owned())
            }
            Ok(analyzers) => {
                let external: Vec<_> = analyzers
                    .iter()
                    .filter(|analyzer| analyzer.kind == AnalyzerKind::ExternalAccess)
                    .collect();
                if let Some(active) = external
                    .iter()
                    .find(|analyzer| analyzer.status == AnalyzerStatus::Active)
                {
                    RegionVerdict::Pass(format!("Analyzer {} is active.", active.name))
                } else if external
                    .iter()
                    .any(|analyzer| analyzer.status == AnalyzerStatus::Creating)
                {
                    RegionVerdict::Insufficient(
                        "An external access analyzer is still being created.".to_owned(),
                    )
                } else if external.is_empty() {
                    RegionVerdict::Fail(
                        "No external access analyzer exists in this account; an organization analyzer elsewhere is not visible to this role."
                            .to_owned(),
                    )
                } else {
                    RegionVerdict::Findings {
                        failures: external
                            .into_iter()
                            .map(|a| {
                                Failure::regional(
                                    "access-analyzer",
                                    region,
                                    &a.name,
                                    format!(
                                        "External access analyzer {} is disabled or failed.",
                                        a.name
                                    ),
                                )
                            })
                            .collect(),
                        unproven: Vec::new(),
                        read: true,
                        gaps: Vec::new(),
                    }
                }
            }
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "IAM Access Analyzer",
        "AWS IAM Access Analyzer ListAnalyzers",
        verdicts,
    )
}

fn config_verdict(region: &str, state: &ConfigState) -> RegionVerdict {
    let Some(recorder) = &state.recorder else {
        return RegionVerdict::Fail("No AWS Config recorder exists.".to_owned());
    };
    let name = &recorder.name;
    let failed = |text| RegionVerdict::Findings {
        failures: vec![Failure::regional("config-recorder", region, name, text)],
        unproven: Vec::new(),
        read: true,
        gaps: Vec::new(),
    };
    if !recorder.recording {
        failed(format!("Recorder {name} is not recording."))
    } else if recorder.last_status == RecorderLastStatus::Failure {
        failed(format!("Recorder {name} reported a failed last status."))
    } else if recorder.last_status == RecorderLastStatus::NoResult {
        RegionVerdict::Insufficient(format!(
            "Recorder {name} has not reported a recording result yet."
        ))
    } else if !state.delivery_channel {
        failed(format!("Recorder {name} has no delivery channel."))
    } else if INCLUDE_CONFIG_SERVICE_LINKED_ROLE_CHECK
        && !recorder.role_arn.ends_with(CONFIG_SERVICE_LINKED_ROLE)
    {
        failed(format!(
            "Recorder {name} does not use the AWS Config service-linked role."
        ))
    } else if !recorder.all_supported {
        RegionVerdict::Insufficient(format!("Recorder {name} records only some resource types."))
    } else {
        RegionVerdict::Pass(format!(
            "Recorder {name} records all supported resource types and has a delivery channel."
        ))
    }
}

pub(crate) async fn config_recorder<S: Source>(source: &S, regions: &[String]) -> Evaluation {
    let mut verdicts = Vec::new();
    for region in regions {
        let verdict = match source.config_state(region).await {
            Err(error) => RegionVerdict::Unread(
                error,
                "AWS Config DescribeConfigurationRecorders".to_owned(),
            ),
            Ok(state) => config_verdict(region, &state),
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "AWS Config",
        "AWS Config DescribeConfigurationRecorders, DescribeConfigurationRecorderStatus and DescribeDeliveryChannels",
        verdicts,
    )
}

pub(crate) async fn security_hub_from_reads<S: Source>(
    source: &S,
    security_hub_by_region: &RegionalSecurityHub,
    deadline: Instant,
) -> Evaluation {
    let mut verdicts = Vec::with_capacity(security_hub_by_region.len());
    for (region, hub_res) in security_hub_by_region {
        let verdict = match hub_res {
            Err(error) => RegionVerdict::Unread(*error, "Security Hub DescribeHub".to_owned()),
            Ok(false) => RegionVerdict::Insufficient(
                "Security Hub CSPM is not enabled in this Region.".to_owned(),
            ),
            Ok(true) => match by(
                deadline,
                all_pages(|token| source.enabled_standards(region, token)),
            )
            .await
            {
                Err(error) => {
                    RegionVerdict::Unread(error, "Security Hub GetEnabledStandards".to_owned())
                }
                Ok(standards) if standards.contains(&StandardStatus::Ready) => {
                    let ready = standards
                        .iter()
                        .filter(|status| **status == StandardStatus::Ready)
                        .count();
                    RegionVerdict::Pass(format!(
                        "Security Hub CSPM is enabled with {ready} ready standard{}.",
                        if ready == 1 { "" } else { "s" }
                    ))
                }
                Ok(_) => RegionVerdict::Insufficient(
                    "Security Hub CSPM is enabled with no ready standard.".to_owned(),
                ),
            },
        };
        verdicts.push((region.clone(), verdict));
    }
    regional(
        "Security Hub",
        "AWS Security Hub DescribeHub and GetEnabledStandards",
        verdicts,
    )
}

/// Names the run's time budget as the call that could not finish.
const BUDGET: &str = "The run's time budget";

/// One read that must finish by the deadline; past it, the read is a gap, and what was read
/// before it is kept. A read that would start after the deadline is not started.
pub(crate) async fn by<T>(
    deadline: Instant,
    read: impl Future<Output = Result<T, CallError>>,
) -> Result<T, CallError> {
    if Instant::now() >= deadline {
        return Err(CallError::Unavailable);
    }
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or(Err(CallError::Unavailable))
}

/// One test that must finish by the deadline; past it, the test is insufficient evidence.
async fn test_by(deadline: Instant, test: impl Future<Output = Evaluation>) -> Evaluation {
    tokio::time::timeout_at(deadline, test)
        .await
        .unwrap_or_else(|_| Evaluation::unreadable(BUDGET, CallError::Unavailable))
}

/// Runs every test by the deadline and returns each with its rule (in [`rules::ALL`] order)
/// alongside the single `finished_at` timestamp minted after all provider reads complete so
/// time-sensitive evaluations and offline replay judges observe the exact same UTC instant.
/// The credential report is requested first and read near the end, so IAM generates it while
/// the other tests read.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_all<S: Source>(
    source: &S,
    regions: &[String],
    standard: &PasswordStandard,
    essential_eight: &EssentialEightSettings,
    identity_center_settings: &IdentityCenterSettings,
    hr_roster: &hr_roster::Latest,
    started_at: DateTime<Utc>,
    deadline: Instant,
) -> (Vec<(RuleIdentity, Evaluation)>, DateTime<Utc>) {
    let requested = by(deadline, source.request_credential_report()).await;
    let account_bpa = by(deadline, source.public_access_block()).await;
    let s3 = s3_public_access_from_read(&account_bpa);
    let regional_trails = read_trails(source, regions, deadline).await;
    let trail_statuses = read_trail_statuses(source, &regional_trails, deadline).await;
    let trails = cloudtrail_from_reads(source, &regional_trails, &trail_statuses, deadline).await;
    let regional_guardduty = read_guardduty_state(source, regions, deadline).await;
    let guardduty = guardduty_from_reads(&regional_guardduty);
    let ebs = test_by(deadline, ebs_encryption(source, regions)).await;
    let analyzer = test_by(deadline, access_analyzer(source, regions)).await;
    let recorder = test_by(deadline, config_recorder(source, regions)).await;
    let regional_security_hub = read_security_hub(source, regions, deadline).await;
    let hub = security_hub_from_reads(source, &regional_security_hub, deadline).await;
    let group_rules = ec2::group_rules(source, regions, deadline).await;
    let admin_ports = test_by(deadline, ec2::admin_ports(source, &group_rules)).await;
    let high_risk_ports = ec2::high_risk_ports(&group_rules);
    let volumes = test_by(deadline, ec2::volumes_encrypted(source, regions)).await;
    let snapshots = test_by(deadline, ec2::public_snapshots(source, regions)).await;
    let images = test_by(deadline, ec2::public_images(source, regions)).await;
    let rds = rds::read(source, regions, deadline).await;
    let rds_public = rds::instances_not_public(&rds);
    let rds_encrypted = rds::instances_and_clusters_encrypted(&rds);
    let rds_backups = rds::backups_enabled(&rds, &essential_eight.rds_backups);
    let rds_snapshots_public = rds::snapshots_not_public(&rds);
    let rds_snapshots_encrypted = rds::snapshots_encrypted(&rds);
    let documentdb_encrypted = rds::clusters_encrypted(&rds, rds::DOCUMENTDB, "DocumentDB");
    let documentdb_snapshots_public =
        rds::cluster_snapshots_not_public(&rds, rds::DOCUMENTDB, "DocumentDB");
    let neptune_encrypted = rds::clusters_encrypted(&rds, rds::NEPTUNE, "Neptune");
    let neptune_snapshots_public = rds::cluster_snapshots_not_public(&rds, rds::NEPTUNE, "Neptune");
    let queues = test_by(deadline, public::queues(source, regions)).await;
    let topics = test_by(deadline, public::topics(source, regions)).await;
    let keys = test_by(deadline, public::keys(source, regions)).await;
    let lambdas = public::list_functions(source, regions, deadline).await;
    let functions = test_by(deadline, public::functions(source, &lambdas)).await;
    let function_urls = test_by(deadline, public::function_urls(source, &lambdas)).await;
    let repositories = test_by(deadline, public::repositories(source, regions)).await;
    let documents = test_by(deadline, public::documents(source, regions)).await;
    let file_systems = storage::file_systems_encrypted(source, regions, deadline).await;
    let replication_groups = storage::replication_groups_encrypted(source, regions, deadline).await;
    let opensearch_domains = storage::read_domains(source, regions, deadline).await;
    let domains = storage::domains_encrypted_from_reads(&opensearch_domains);
    let domains_in_vpc = critical::opensearch_in_vpc(&opensearch_domains);
    let redshift_clusters = redshift::clusters(source, regions, deadline).await;
    let redshift = storage::redshift_clusters_encrypted(&redshift_clusters);
    let redshift_public = redshift::not_public(&redshift_clusters);
    let redshift_ports = redshift::port_not_open(&redshift_clusters, &group_rules);
    let workgroups = redshift::workgroups_not_public(source, regions, deadline).await;
    let dax = storage::dax_clusters_encrypted(source, regions, deadline).await;
    let recovery_points = storage::recovery_points_encrypted(source, regions, deadline).await;
    let summary = by(deadline, source.account_summary()).await;
    let policy = by(deadline, source.password_policy()).await;
    let authorization = by(
        deadline,
        all_pages(|token| source.authorization_details(token)),
    )
    .await
    .map(Authorizations::new);
    let ec2_instances = essential_eight::read_ec2_instances(source, regions, deadline).await;
    let managed_instances =
        essential_eight::read_managed_instances(source, regions, deadline).await;
    let inspector_status = essential_eight::read_inspector_status(source, regions, deadline).await;
    let vault_details = essential_eight_backup::read_vault_details(source, regions, deadline).await;
    let backup_plans = essential_eight_backup::read_backup_plans(source, regions, deadline).await;
    let protected_resources =
        essential_eight_backup::read_protected_resources(source, regions, deadline).await;
    let inspector_sla = essential_eight::inspector_vulnerability_sla(
        source,
        &ec2_instances,
        &inspector_status,
        deadline,
    )
    .await;
    let backup_vault_policies =
        essential_eight_backup::read_vault_access_policies(source, &vault_details, deadline).await;
    let inspector_coverage = essential_eight::inspector_scanning_coverage(
        source,
        &ec2_instances,
        &inspector_status,
        &essential_eight.inspector_scanning_coverage,
        deadline,
    )
    .await;
    let ssm_windows_features = essential_eight::ssm_windows_feature_inventory(
        source,
        &ec2_instances,
        &managed_instances,
        deadline,
    )
    .await;
    let mut ssm_associations_cache: RegionalSsmAssociationsCache = BTreeMap::new();
    let mut s3_buckets_cache: Option<Result<Vec<S3Bucket>, CallError>> = None;
    let ssm_app_control = essential_eight::ssm_app_control_compliance(
        source,
        &ec2_instances,
        &managed_instances,
        &mut ssm_associations_cache,
        &essential_eight.ssm_app_control,
        deadline,
    )
    .await;
    let backup_plan_reads =
        essential_eight_backup::read_plan_selections_and_jobs(source, &backup_plans, deadline)
            .await;
    let restore_jobs = essential_eight_backup::read_restore_jobs(source, regions, deadline).await;
    let backup_vault_resilience = essential_eight_backup::backup_vault_security_and_resilience(
        source,
        &vault_details,
        &backup_plans,
        &essential_eight.backup_vault_resilience,
        deadline,
    )
    .await;
    let need_log_groups = essential_eight
        .cw_app_control_logging
        .label(CW_APP_CONTROL_PARAMETER.key)
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || matches!(
            essential_eight
                .cw_server_log_forwarding
                .get(SERVER_LOG_GROUPS.key)
                .map(|s| &s.state),
            Some(State::Operator { .. })
        )
        || essential_eight
            .cw_log_group_protection
            .names(CW_SECURITY_LOG_GROUP_PREFIXES.key)
            .is_some_and(|v| !v.is_empty())
        || regional_trails.iter().any(|(_, res)| {
            res.as_ref().is_ok_and(|trails| {
                trails.iter().any(|t| {
                    t.cloudwatch_logs_log_group_arn
                        .as_deref()
                        .is_some_and(|a| !a.trim().is_empty())
                })
            })
        });
    let regional_log_groups = if need_log_groups {
        Some(read_log_groups(source, regions, deadline).await)
    } else {
        None
    };
    let cw_app_control_logs = essential_eight::cloudwatch_app_control_event_logging(
        source,
        regions,
        regional_log_groups.as_ref(),
        &mut ssm_associations_cache,
        &essential_eight.cw_app_control_logging,
        deadline,
    )
    .await;
    let s3_object_lock = essential_eight_backup::s3_object_lock_compliance(
        source,
        &mut s3_buckets_cache,
        &essential_eight.s3_object_lock,
        deadline,
    )
    .await;
    let unsupported_runtimes = essential_eight::unsupported_online_service_runtimes(
        source,
        &regional_security_hub,
        deadline,
    )
    .await;
    let account_security_contact_eval = account_security_contact::account_security_contact(
        source,
        &essential_eight.account_security_contact,
        deadline,
    )
    .await;
    let cloudtrail_log_protection_eval = cloudtrail_log_protection::cloudtrail_log_protection(
        source,
        &regional_trails,
        &trail_statuses,
        &mut s3_buckets_cache,
        &authorization,
        &essential_eight.cloudtrail_log_protection,
        deadline,
    )
    .await;
    let elb_exposure = read_elb_exposure(source, &ec2_instances, deadline).await;
    let cw_server_log_forwarding_eval =
        cloudwatch_server_logs::cloudwatch_server_log_forwarding_and_alerts(
            source,
            &ec2_instances,
            &elb_exposure,
            regional_log_groups.as_ref(),
            &mut ssm_associations_cache,
            &essential_eight.cw_server_log_forwarding,
            deadline,
        )
        .await;
    let guardduty_runtime_eval = guardduty_runtime::guardduty_runtime_and_server_coverage(
        source,
        &ec2_instances,
        &elb_exposure,
        &regional_guardduty,
        deadline,
    )
    .await;
    let triage_read = security_findings_triage::read_security_findings_triage(
        source,
        &regional_guardduty,
        &regional_security_hub,
        &essential_eight.security_findings_triage,
        deadline,
    )
    .await;
    let identity_center_reads =
        identity_center::read(source, regions, authorization.as_ref().ok(), deadline).await;
    let s3_buckets_public =
        critical::s3_buckets_not_public(source, &account_bpa, &mut s3_buckets_cache, deadline)
            .await;
    let autoscaling_public_ip =
        critical::autoscaling_launchconfig_no_public_ip(source, regions, deadline).await;
    let agentcore_runtime_vpc =
        critical::bedrock_agentcore_runtime_vpc(source, regions, deadline).await;
    let agentcore_gateway_auth =
        critical::bedrock_agentcore_gateway_authorizer(source, regions, deadline).await;
    let agentcore_browser_vpc =
        critical::bedrock_agentcore_browser_vpc(source, regions, deadline).await;
    let agentcore_code_interpreter_private =
        critical::bedrock_agentcore_code_interpreter_private(source, regions, deadline).await;
    let codebuild_plaintext_creds =
        critical::codebuild_no_plaintext_aws_credentials(source, regions, deadline).await;
    let dms_not_public =
        critical::dms_replication_instance_not_public(source, regions, deadline).await;
    let emr_primary_public_ip =
        critical::emr_primary_node_no_public_ip(source, regions, deadline).await;
    let emr_block_public = critical::emr_block_public_access(source, regions, deadline).await;
    let msk_public = critical::msk_not_public(source, regions, deadline).await;
    let sagemaker_direct_internet =
        critical::sagemaker_notebook_no_direct_internet(source, regions, deadline).await;
    // Read beside the credential report: an account with many keys or buckets must not use up the time the
    // report needs, nor a slow report the time of these reads.
    let (report, (key_rotation, flow_logs, certificates, distributions, bucket_transport), ()) = tokio::join!(
        report_when_ready(source, requested, deadline),
        async {
            (
                key_rotation::enabled(source, regions, deadline).await,
                flow_logs::enabled(source, regions, deadline).await,
                certificates::read(source, regions, deadline).await,
                cloudfront::read(source, deadline).await,
                bucket_transport::https_only(source, regions, &mut s3_buckets_cache, deadline)
                    .await,
            )
        },
        super::inspector_feed::read_again(source, regions, deadline)
    );
    let instance_metadata = instance_metadata::tokens_required(&ec2_instances);
    let iam = IamFacts {
        report,
        summary,
        authorization,
    };
    let finished_at = source.utc_now().max(started_at);
    let certificates_valid = certificates::not_expiring(
        &certificates,
        &essential_eight.certificate_expiry,
        finished_at,
    );
    let access_keys = iam::access_keys_rotated(&iam, &essential_eight.access_key_age, finished_at);
    let cw_log_group_protection_eval =
        cloudwatch_log_group_protection::cloudwatch_log_group_protection(
            source.account_id(),
            &regional_trails,
            regional_log_groups.as_ref(),
            &iam.authorization,
            &essential_eight.cw_log_group_protection,
        );
    let security_findings_triage_eval = security_findings_triage::evaluate_security_findings_triage(
        &triage_read,
        &essential_eight.security_findings_triage,
        finished_at,
    );
    let backup_vault_access = essential_eight_backup::backup_vault_access_controls(
        source.account_id(),
        &vault_details,
        &backup_vault_policies,
        &iam.authorization,
        &essential_eight.backup_vault_access,
        finished_at,
    );
    let ssm_os_eol = essential_eight::ssm_os_version_and_eol(
        &ec2_instances,
        &managed_instances,
        &essential_eight.ssm_os_eol,
        finished_at,
    );
    let ssm_os_currency = essential_eight::ssm_os_release_currency(
        &ec2_instances,
        &managed_instances,
        &essential_eight.ssm_os_currency,
    );
    let backup_plan_coverage = essential_eight_backup::backup_plan_coverage_and_jobs(
        &backup_plans,
        &backup_plan_reads,
        &protected_resources,
        &essential_eight.backup_plan_coverage,
        finished_at,
    );
    let backup_restore_test = essential_eight_backup::backup_restore_testing(
        &protected_resources,
        &restore_jobs,
        &essential_eight.backup_restore_testing,
        finished_at,
    );
    let backup_vault_lock = essential_eight_backup::backup_vault_lock_immutability(
        &vault_details,
        &essential_eight.backup_vault_lock,
        finished_at,
    );
    let identity_center_privileged_access = identity_center::privileged_access_approved(
        &identity_center_reads,
        &identity_center_settings.privileged_access,
    );
    let identity_center_leavers = identity_center::leavers_deactivated(
        &identity_center_reads,
        hr_roster,
        &identity_center_settings.leavers,
        finished_at,
    );
    let identity_center_session_duration = identity_center::session_duration(
        &identity_center_reads,
        &identity_center_settings.session_duration,
    );
    let [
        identity_center_privileged_access,
        identity_center_leavers,
        identity_center_session_duration,
    ] = [
        identity_center_privileged_access,
        identity_center_leavers,
        identity_center_session_duration,
    ]
    .map(|evaluation| Evaluation {
        organization: identity_center_reads.organization.clone(),
        ..evaluation
    });
    let mut evaluations = vec![
        (rules::S3_PUBLIC_ACCESS, s3),
        (rules::CLOUDTRAIL, trails),
        (rules::ROOT_MFA, root_mfa(&iam)),
        (rules::ROOT_ACCESS_KEYS, root_access_keys(&iam)),
        (
            rules::PASSWORD_POLICY,
            password_policy(policy, &iam, standard),
        ),
        (rules::GUARDDUTY, guardduty),
        (rules::EBS_ENCRYPTION, ebs),
        (rules::ACCESS_ANALYZER, analyzer),
        (rules::CONFIG_RECORDER, recorder),
        (rules::SECURITY_HUB, hub),
        (rules::CONSOLE_USERS_MFA, iam::console_users_mfa(&iam)),
        (rules::ADMIN_USERS_MFA, iam::admin_users_mfa(&iam)),
        (
            rules::FULL_ADMIN_POLICIES,
            iam::full_admin_policies(&iam.authorization),
        ),
        (rules::ADMIN_PORTS, admin_ports),
        (rules::HIGH_RISK_PORTS, high_risk_ports),
        (rules::VOLUMES_ENCRYPTED, volumes),
        (rules::PUBLIC_SNAPSHOTS, snapshots),
        (rules::PUBLIC_IMAGES, images),
        (rules::RDS_NOT_PUBLIC, rds_public),
        (rules::RDS_ENCRYPTED, rds_encrypted),
        (rules::RDS_SNAPSHOTS_NOT_PUBLIC, rds_snapshots_public),
        (rules::RDS_SNAPSHOTS_ENCRYPTED, rds_snapshots_encrypted),
        (rules::DOCUMENTDB_ENCRYPTED, documentdb_encrypted),
        (
            rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
            documentdb_snapshots_public,
        ),
        (rules::NEPTUNE_ENCRYPTED, neptune_encrypted),
        (
            rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
            neptune_snapshots_public,
        ),
        (rules::QUEUE_POLICY, queues),
        (rules::TOPIC_POLICY, topics),
        (rules::KEY_POLICY, keys),
        (rules::FUNCTION_POLICY, functions),
        (rules::FUNCTION_URL_AUTH, function_urls),
        (rules::REPOSITORY_POLICY, repositories),
        (rules::PUBLIC_DOCUMENTS, documents),
        (rules::EFS_ENCRYPTED, file_systems),
        (rules::ELASTICACHE_ENCRYPTED, replication_groups),
        (rules::OPENSEARCH_ENCRYPTED, domains),
        (rules::REDSHIFT_ENCRYPTED, redshift),
        (rules::DAX_ENCRYPTED, dax),
        (rules::RECOVERY_POINTS_ENCRYPTED, recovery_points),
        (rules::REDSHIFT_NOT_PUBLIC, redshift_public),
        (rules::REDSHIFT_PORT_NOT_OPEN, redshift_ports),
        (rules::REDSHIFT_SERVERLESS_NOT_PUBLIC, workgroups),
        (rules::INSPECTOR_VULNERABILITY_SLA, inspector_sla),
        (rules::BACKUP_VAULT_ACCESS_CONTROLS, backup_vault_access),
        (rules::INSPECTOR_SCANNING_COVERAGE, inspector_coverage),
        (rules::SSM_WINDOWS_FEATURE_INVENTORY, ssm_windows_features),
        (rules::SSM_APP_CONTROL_COMPLIANCE, ssm_app_control),
        (rules::SSM_OS_VERSION_AND_EOL, ssm_os_eol),
        (rules::SSM_OS_RELEASE_CURRENCY, ssm_os_currency),
        (rules::BACKUP_PLAN_COVERAGE_AND_JOBS, backup_plan_coverage),
        (rules::BACKUP_RESTORE_TESTING, backup_restore_test),
        (rules::BACKUP_VAULT_LOCK_IMMUTABILITY, backup_vault_lock),
        (
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            backup_vault_resilience,
        ),
        (
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            cw_app_control_logs,
        ),
        (rules::S3_OBJECT_LOCK_COMPLIANCE, s3_object_lock),
        (
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
            unsupported_runtimes,
        ),
        (
            rules::ACCOUNT_SECURITY_CONTACT,
            account_security_contact_eval,
        ),
        (
            rules::CLOUDTRAIL_LOG_PROTECTION,
            cloudtrail_log_protection_eval,
        ),
        (
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            cw_log_group_protection_eval,
        ),
        (
            rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
            cw_server_log_forwarding_eval,
        ),
        (
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            guardduty_runtime_eval,
        ),
        (
            rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
            security_findings_triage_eval,
        ),
        (
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
            identity_center_privileged_access,
        ),
        (
            rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
            identity_center_leavers,
        ),
        (
            rules::IDENTITY_CENTER_SESSION_DURATION,
            identity_center_session_duration,
        ),
        (rules::S3_BUCKETS_NOT_PUBLIC, s3_buckets_public),
        (
            rules::AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP,
            autoscaling_public_ip,
        ),
        (rules::BEDROCK_AGENTCORE_RUNTIME_VPC, agentcore_runtime_vpc),
        (
            rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
            agentcore_gateway_auth,
        ),
        (rules::BEDROCK_AGENTCORE_BROWSER_VPC, agentcore_browser_vpc),
        (
            rules::BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
            agentcore_code_interpreter_private,
        ),
        (
            rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS,
            codebuild_plaintext_creds,
        ),
        (rules::DMS_REPLICATION_INSTANCE_NOT_PUBLIC, dms_not_public),
        (rules::EMR_PRIMARY_NODE_NO_PUBLIC_IP, emr_primary_public_ip),
        (rules::EMR_BLOCK_PUBLIC_ACCESS, emr_block_public),
        (rules::OPENSEARCH_IN_VPC, domains_in_vpc),
        (rules::MSK_NOT_PUBLIC, msk_public),
        (
            rules::SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET,
            sagemaker_direct_internet,
        ),
        (rules::RDS_BACKUPS, rds_backups),
        (rules::ACCESS_KEYS_ROTATED, access_keys),
        (rules::KMS_KEY_ROTATION, key_rotation),
        (rules::VPC_FLOW_LOGS, flow_logs),
        (rules::ACM_CERTIFICATES, certificates_valid),
        (
            rules::CLOUDFRONT_HTTPS,
            cloudfront::https_only(&distributions),
        ),
        (
            rules::CLOUDFRONT_WAF,
            cloudfront::waf_enabled(&distributions),
        ),
        (rules::EC2_IMDSV2, instance_metadata),
        (rules::S3_HTTPS_ONLY, bucket_transport),
    ];
    source.left_out().describe(&mut evaluations);
    untested::note(&ec2_instances, &mut evaluations);
    (evaluations, finished_at)
}

/// Every test recorded as insufficient evidence for a run that could not read the account.
pub(crate) fn not_read(
    error: CallError,
    call: &str,
    essential_eight: &EssentialEightSettings,
    identity_center: &IdentityCenterSettings,
) -> Vec<(RuleIdentity, Evaluation)> {
    rules::ALL
        .iter()
        .map(|rule| {
            (
                *rule,
                Evaluation::unreadable_for(rule.id, call, error, essential_eight, identity_center),
            )
        })
        .collect()
}

fn is_regional(rule: &RuleIdentity) -> bool {
    rule.permissions.contains(&"ec2:DescribeRegions")
}

/// The contract result of one test of one run, with every sentence it listed.
#[cfg(test)]
pub(crate) fn result<'a>(
    account: impl Into<Label<'a>>,
    regions: &[String],
    rule: RuleIdentity,
    evaluation: Evaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    build(
        account.into(),
        regions,
        rule,
        &evaluation,
        None,
        started_at,
        finished_at,
    )
}

/// The result of one test as a run records it. A result that lists what each Region held keeps
/// as many of its sentences as the export of its check for `workspace` allows within the size
/// `portable::verify` reads, and counts the rest, so that every recorded check can be exported
/// and replayed offline. Every call that left a gap stays named and each Region keeps its most
/// important sentences (see [`Trim`]). Its outcome and coverage are those of the whole.
pub(crate) fn recorded<'a>(
    workspace: &str,
    account: impl Into<Label<'a>>,
    regions: &[String],
    rule: RuleIdentity,
    evaluation: Evaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    portable::without_unfit_resources(
        workspace,
        recorded_whole(
            workspace,
            account,
            regions,
            rule,
            evaluation,
            started_at,
            finished_at,
        ),
    )
}

/// [`recorded`] before a failing-resource list that would not fit is dropped.
fn recorded_whole<'a>(
    workspace: &str,
    account: impl Into<Label<'a>>,
    regions: &[String],
    rule: RuleIdentity,
    evaluation: Evaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let account = account.into();
    let fit_observations = |eval: &Evaluation, floor: Option<&HashSet<(usize, usize)>>| {
        let keeping = |kept: Option<&HashSet<(usize, usize)>>| {
            build(account, regions, rule, eval, kept, started_at, finished_at)
        };
        let whole = keeping(None);
        let trim = Trim::new(&eval.facts);
        if trim.order.is_empty() || portable::fits(workspace, &whole) {
            return whole;
        }
        // The room the kept sentences and notes may take beyond a result that lists none. The
        // choice for any room up to what the export leaves fits, and the choice for `over` never
        // does, so the room found is at least what the export leaves: a sentence left out did not
        // fit next to the more important ones kept.
        let (mut fitting, mut over) = (0, trim.most);
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if portable::fits(workspace, &keeping(Some(&trim.choice(middle)))) {
                fitting = middle;
            } else {
                over = middle;
            }
        }
        let chosen = trim.choice(fitting);
        if let Some(required) = floor
            && !required.is_subset(&chosen)
        {
            return keeping(Some(required));
        }
        keeping(Some(&chosen))
    };

    let trimmed = fit_observations(&evaluation, None);
    if portable::fits(workspace, &trimmed) {
        return trimmed;
    }

    // Even after observation trimming, thousands of recorded principals in judged payloads can
    // exceed `portable::MAX_BYTES` (64 KiB). Binary-search the largest prefix `k >= 1` (keeping
    // unapproved witnesses first) that fits within `portable::MAX_BYTES` while preserving
    // essential observations (every distinct failed API call plus each fact's first sentence of
    // each weight), recording the omitted count with checked arithmetic. If the uncompacted
    // outcome was `Passed`, fail closed to `InsufficientEvidence` because offline replay cannot
    // verify omitted principals.
    let Some(raw_judged) = evaluation.judged.clone() else {
        return trimmed;
    };

    let compact_with = |trimmed: CheckResult,
                        total: usize,
                        with_prefix: &dyn Fn(usize) -> Option<Evaluation>| {
        if total <= 1 {
            return trimmed;
        }
        let essential_kept = Trim::new(&evaluation.facts).essential;
        let empty_kept = HashSet::new();
        let fits_prefix = |keep: usize, kept: &HashSet<(usize, usize)>| {
            let Some(candidate) = with_prefix(keep) else {
                return false;
            };
            portable::fits(
                workspace,
                &build(
                    account,
                    regions,
                    rule,
                    &candidate,
                    Some(kept),
                    started_at,
                    finished_at,
                ),
            )
        };
        let floor = if fits_prefix(1, &essential_kept) {
            &essential_kept
        } else if fits_prefix(1, &empty_kept) {
            &empty_kept
        } else {
            return with_prefix(1).map_or(trimmed, |candidate| fit_observations(&candidate, None));
        };
        let (mut fitting, mut over) = (1usize, total);
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if fits_prefix(middle, floor) {
                fitting = middle;
            } else {
                over = middle;
            }
        }
        with_prefix(fitting).map_or(trimmed, |candidate| {
            fit_observations(&candidate, Some(floor))
        })
    };

    if rule.id == rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id {
        let Ok(parsed) =
            serde_json::from_value::<identity_center_settings::JudgedPrivilegedAccess>(raw_judged)
        else {
            return trimmed;
        };
        let total = parsed.admin_principals.len();
        let with_prefix = |keep: usize| -> Option<Evaluation> {
            let omitted = total
                .checked_sub(keep)
                .and_then(|delta| parsed.omitted_admin_principals.checked_add(delta))?;
            let mut compacted = parsed.clone();
            compacted.admin_principals.truncate(keep);
            compacted.omitted_admin_principals = omitted;
            let mut eval = evaluation.clone();
            eval.judged = Some(
                serde_json::to_value(&compacted)
                    .expect("compacted JudgedPrivilegedAccess serializes"),
            );
            if omitted > 0 && eval.outcome == Outcome::Passed {
                eval.outcome = Outcome::InsufficientEvidence;
                eval.facts.push(fact(
                    "judged-principals-compacted",
                    "Offline replay export limit",
                    format!(
                        "{omitted} additional administrator principals were omitted from the judged payload to fit the 64 KiB portable export limit, so offline replay cannot verify all approved principals."
                    ),
                    "Open Compliance portable export",
                ));
            }
            Some(eval)
        };
        return compact_with(trimmed, total, &with_prefix);
    }

    if rule.id == rules::CLOUDTRAIL_LOG_PROTECTION.id {
        let Ok(JudgedPayload::Evaluated(parsed)) =
            serde_json::from_value::<JudgedPayload<CloudTrailLogProtectionInputs>>(raw_judged)
        else {
            return trimmed;
        };
        let total = parsed.iam_holders.len();
        let with_prefix = |keep: usize| -> Option<Evaluation> {
            let omitted = total
                .checked_sub(keep)
                .and_then(|delta| parsed.omitted_iam_holders.checked_add(delta))?;
            let mut compacted = parsed.clone();
            compacted.iam_holders.truncate(keep);
            compacted.omitted_iam_holders = omitted;
            let mut eval = evaluation.clone();
            eval.judged = Some(to_judged_value(compacted));
            if omitted > 0 && eval.outcome == Outcome::Passed {
                eval.outcome = Outcome::InsufficientEvidence;
                eval.facts.push(fact(
                    "judged-iam-holders-compacted",
                    "Offline replay export limit",
                    format!(
                        "{omitted} additional IAM log-administrator principals were omitted from the judged payload to fit the 64 KiB portable export limit, so offline replay cannot verify all approved principals."
                    ),
                    "Open Compliance portable export",
                ));
            }
            Some(eval)
        };
        return compact_with(trimmed, total, &with_prefix);
    }

    if rule.id == rules::CLOUDWATCH_LOG_GROUP_PROTECTION.id {
        let Ok(JudgedPayload::Evaluated(parsed)) =
            serde_json::from_value::<JudgedPayload<CloudWatchLogGroupProtectionInputs>>(raw_judged)
        else {
            return trimmed;
        };
        let total = parsed.iam_holders.len();
        let with_prefix = |keep: usize| -> Option<Evaluation> {
            let omitted = total
                .checked_sub(keep)
                .and_then(|delta| parsed.omitted_iam_holders.checked_add(delta))?;
            let mut compacted = parsed.clone();
            compacted.iam_holders.truncate(keep);
            compacted.omitted_iam_holders = omitted;
            let mut eval = evaluation.clone();
            eval.judged = Some(to_judged_value(compacted));
            if omitted > 0 && eval.outcome == Outcome::Passed {
                eval.outcome = Outcome::InsufficientEvidence;
                eval.facts.push(fact(
                    "judged-iam-holders-compacted",
                    "Offline replay export limit",
                    format!(
                        "{omitted} additional IAM log-administrator principals were omitted from the judged payload to fit the 64 KiB portable export limit, so offline replay cannot verify all approved principals."
                    ),
                    "Open Compliance portable export",
                ));
            }
            Some(eval)
        };
        return compact_with(trimmed, total, &with_prefix);
    }

    trimmed
}

/// What a result says in place of the sentences it left out.
pub(crate) fn left_out(count: usize) -> String {
    format!(
        "{count} more not listed here, so that this result can be exported and replayed offline."
    )
}

/// What a result says of a fact whose `count` sentences it left out, every one of them.
pub(crate) fn none_listed(count: usize) -> String {
    format!(
        "{count} {} not listed here, so that this result can be exported and replayed offline.",
        if count == 1 { "finding" } else { "findings" }
    )
}

/// The length `text` takes inside a string of an export, as JSON escapes it.
fn exported_len(text: &str) -> usize {
    serde_json::to_string(text).map_or(text.len(), |json| json.len() - 2)
}

/// How a result too large to export chooses the sentences it keeps. Only the details of the
/// facts change from one choice to another, so the length they take in an export tells how
/// much more one choice takes than another.
struct Trim<'a> {
    facts: &'a [Fact],
    /// Every listed sentence as `(fact, sentence)`, most important first. A sentence that names
    /// a call that left a gap, the first of its call and reason in its Region, comes first, so
    /// that a result always names the calls it could not read, with the Regions taking turns;
    /// then each Region's first sentence of each weight, so that a Region is never reduced to a
    /// count; then the rest, failures first, then what the test could not judge, then the reads
    /// that left gaps, with the Regions taking turns within a weight, so that one Region with
    /// many sentences leaves no other without any.
    order: Vec<(usize, usize)>,
    /// Rank-0 distinct gap-call sentences plus rank-1 first sentences of each weight per fact,
    /// kept as the observation floor when compacting oversized `judged` payloads.
    essential: HashSet<(usize, usize)>,
    /// The length each sentence's text takes in an export, by fact and sentence.
    sizes: Vec<Vec<usize>>,
    /// The length each fact's detail takes in an export when it lists every sentence.
    whole: Vec<usize>,
    /// The length each fact's detail takes in an export when it lists none.
    none: Vec<usize>,
    /// More room than any choice takes: the choice for it keeps every sentence.
    most: usize,
}

impl<'a> Trim<'a> {
    fn new(facts: &'a [Fact]) -> Self {
        // (rank, weight, turn of its call or of its Region within the weight, fact, sentence)
        let mut ranked: Vec<(u8, Weight, usize, usize, usize)> = Vec::new();
        for (fact, listed) in facts.iter().enumerate() {
            let mut turns: BTreeMap<Weight, usize> = BTreeMap::new();
            let mut calls: Vec<&(String, CoverageReason)> = Vec::new();
            for (sentence, one) in listed.sentences.iter().enumerate() {
                let turn = turns.entry(one.weight).or_default();
                let named = one.call.as_ref().filter(|call| !calls.contains(call));
                ranked.push(match named {
                    Some(call) => {
                        calls.push(call);
                        (0, one.weight, calls.len(), fact, sentence)
                    }
                    None if *turn == 0 => (1, one.weight, 0, fact, sentence),
                    None => (2, one.weight, *turn, fact, sentence),
                });
                *turn += 1;
            }
        }
        ranked.sort_unstable();
        let sizes: Vec<Vec<usize>> = facts
            .iter()
            .map(|fact| {
                fact.sentences
                    .iter()
                    .map(|one| exported_len(&one.text))
                    .collect()
            })
            .collect();
        let whole: Vec<usize> = facts
            .iter()
            .map(|fact| exported_len(&fact.detail))
            .collect();
        let none: Vec<usize> = facts
            .iter()
            .map(|fact| exported_len(&none_listed(fact.sentences.len())))
            .collect();
        let most: usize = facts
            .iter()
            .enumerate()
            .map(|(index, fact)| {
                let count = fact.sentences.len();
                whole[index]
                    + none[index]
                    + sizes[index].iter().sum::<usize>()
                    + count
                    + exported_len(&left_out(count))
            })
            .sum();
        let essential: HashSet<(usize, usize)> = ranked
            .iter()
            .filter(|(rank, ..)| *rank <= 1)
            .map(|(.., fact, sentence)| (*fact, *sentence))
            .collect();
        Self {
            facts,
            order: ranked
                .into_iter()
                .map(|(.., fact, sentence)| (fact, sentence))
                .collect(),
            essential,
            sizes,
            whole,
            none,
            most,
        }
    }

    /// The sentences kept when what they and the notes take beyond a result that lists none
    /// may grow to `room`: each in order of importance if it still fits. A sentence that does
    /// not fit is left out, and the ones after it that fit are still kept.
    fn choice(&self, room: usize) -> HashSet<(usize, usize)> {
        let mut shown = vec![0; self.facts.len()];
        let mut texts = vec![0; self.facts.len()];
        let mut lens = self.none.clone();
        let base: usize = self.none.iter().sum();
        let mut total = base;
        let mut kept = HashSet::new();
        for &(fact, sentence) in &self.order {
            let size = self.sizes[fact][sentence];
            let len = self.detail_len(fact, shown[fact] + 1, texts[fact] + size);
            let after = total - lens[fact] + len;
            if after <= base + room {
                total = after;
                lens[fact] = len;
                shown[fact] += 1;
                texts[fact] += size;
                kept.insert((fact, sentence));
            }
        }
        kept
    }

    /// The length in an export of the detail of fact `fact` when it lists `shown` of its
    /// sentences, whose texts take `texts` there, as [`listing`] writes it.
    fn detail_len(&self, fact: usize, shown: usize, texts: usize) -> usize {
        let count = self.facts[fact].sentences.len();
        if shown == count {
            self.whole[fact]
        } else if shown == 0 {
            self.none[fact]
        } else {
            texts + shown + exported_len(&left_out(count - shown))
        }
    }
}

/// The detail of a fact that lists only the sentences `shown`: they and the count of the rest,
/// or the count alone when it lists none.
fn listing(fact: &Fact, shown: Vec<&str>) -> String {
    let count = fact.sentences.len();
    if shown.len() == count {
        fact.detail.clone()
    } else if shown.is_empty() {
        none_listed(count)
    } else {
        let note = left_out(count - shown.len());
        shown
            .into_iter()
            .chain(std::iter::once(note.as_str()))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The facts of an evaluation as observations. With `kept`, a fact lists only its sentences
/// there and counts those it left out; without, every sentence.
fn observations(
    evaluation: &Evaluation,
    kept: Option<&HashSet<(usize, usize)>>,
    observed_at: DateTime<Utc>,
) -> Vec<Observation> {
    evaluation
        .facts
        .iter()
        .enumerate()
        .map(|(index, fact)| {
            let detail = match kept {
                None => fact.detail.clone(),
                Some(kept) => listing(
                    fact,
                    fact.sentences
                        .iter()
                        .enumerate()
                        .filter(|(sentence, _)| kept.contains(&(index, *sentence)))
                        .map(|(_, one)| one.text.as_str())
                        .collect(),
                ),
            };
            Observation {
                key: fact.key.clone(),
                label: fact.label.clone(),
                detail,
                source: fact.source.clone(),
                observed_at,
            }
        })
        .collect()
}

fn displayable(item: &FailingResource) -> bool {
    !item.id.chars().any(char::is_control)
        && !item.name.chars().any(char::is_control)
        && !item.name.contains("redacted-access-key")
        && !item.name.starts_with("iam-access-key (")
}

fn build(
    account: Label<'_>,
    regions: &[String],
    rule: RuleIdentity,
    evaluation: &Evaluation,
    kept: Option<&HashSet<(usize, usize)>>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    // A run that listed no Region asked for the whole account.
    let regional = is_regional(&rule) && !regions.is_empty();
    let requested_scope = if regional {
        regions.to_vec()
    } else {
        vec![account.id.to_owned()]
    };
    let description = if regional {
        format!(
            "{} for {account} in {} Region{}.",
            rule.title,
            regions.len(),
            if regions.len() == 1 { "" } else { "s" }
        )
    } else {
        format!("{} for {account}.", rule.title)
    };
    let mut result = CheckResult::new(
        Collection {
            rule,
            target: Target {
                id: account.id.to_owned(),
                name: account.to_string(),
            },
            run: CollectionRun {
                requested_scope,
                window_from: None,
                as_of: finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: evaluation.coverage.clone(),
        },
        evaluation.outcome,
        observations(evaluation, kept, finished_at),
        description,
    );
    if let Some(finding) = &evaluation.finding {
        result = result.with_finding(finding.clone());
    }
    // IAM and bucket rules already count their own populations. For regional checks
    // the failing resources are more specific than the Regions containing them.
    if result.outcome() == Outcome::Failed
        && evaluation
            .finding
            .as_ref()
            .is_none_or(|finding| finding.unit() == FindingUnit::Region)
        && let Some(finding) = evaluation.item_finding()
    {
        result = result.with_finding(finding);
    }
    if let Some(settings) = &evaluation.settings {
        result = result.with_settings(settings.clone());
    }
    if !evaluation.blocking_settings.is_empty() {
        result = result.with_blocking_settings(evaluation.blocking_settings.iter().copied());
    }
    if let Some(judged) = &evaluation.judged {
        result = result.with_judged(judged.clone());
    }
    // A redaction placeholder cannot distinguish two different source resources.
    let resources = evaluation.failing_resources.as_ref().filter(|items| {
        evaluation.coverage == Coverage::complete() && items.iter().all(displayable)
    });
    result.with_failing_resources(resources.cloned())
}
