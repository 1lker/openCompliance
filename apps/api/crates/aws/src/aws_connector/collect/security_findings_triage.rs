//! `aws-security-findings-timely-triage` (`ISM-1228`).
//!
//! Verifies per selected AWS Region that unarchived Amazon GuardDuty findings
//! (`service.archived == false`) and active AWS Security Hub CSPM `NEW` threat findings
//! (`RecordState == "ACTIVE"`, `Workflow.Status == "NEW"`, excluding CSPM posture controls)
//! do not exceed the workspace's configured per-severity triage SLA hours.
//!
//! Split into an async read phase ([`read_security_findings_triage`]) executed before
//! `finished_at` and a pure evaluation phase ([`evaluate_security_findings_triage`]) scored
//! against `finished_at` so recorded receipts replay offline identically via
//! [`crate::aws_connector::essential_eight_settings::security_findings_triage_outcome`].

use super::Failure;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{DateTime, SecondsFormat, Utc};
use tokio::time::Instant;

use super::{
    Evaluation, Gap, RegionVerdict, RegionalGuardDutyState, RegionalSecurityHub, all_pages, by,
    fact, regional,
};
use crate::{
    aws_connector::{
        essential_eight_constants::{
            GUARDDUTY_GET_FINDINGS_BATCH_MAX, SECONDS_PER_HOUR, ThreatSeverity,
            elapsed_seconds_checked, exceeds_hours_checked, normalize_token,
        },
        essential_eight_settings::{
            CRITICAL_TRIAGE_SLA_HOURS, HIGH_TRIAGE_SLA_HOURS, LOW_TRIAGE_SLA_HOURS,
            MEDIUM_TRIAGE_SLA_HOURS, RecordedSeverityTriageSummary, SECURITYHUB_THREAT_PRODUCTS,
            SecurityFindingsTriageInputs, TRIAGE_MIN_SEVERITY, security_findings_triage_outcome,
            to_judged_value, triage_sla_hours_for,
        },
        source::{CallError, GuardDutyFinding, SecurityHubThreatFinding, Source},
    },
    connector_contract::Outcome,
    test_settings::{self, Parameter, Settings},
};

const GUARDDUTY_LIST_DETECTORS_CALL: &str = "GuardDuty ListDetectors";
const GUARDDUTY_GET_DETECTOR_CALL: &str = "GuardDuty GetDetector";
const GUARDDUTY_LIST_FINDINGS_CALL: &str = "GuardDuty ListFindings";
const GUARDDUTY_GET_FINDINGS_CALL: &str = "GuardDuty GetFindings";
const SECURITYHUB_HUB_CALL: &str = "Security Hub DescribeHub";
const SECURITYHUB_FINDINGS_CALL: &str = "Security Hub GetFindings";
const SECURITYHUB_PRODUCTS_CALL: &str = "Security Hub DescribeProducts";

/// The Security Hub name of GuardDuty, whose findings this test also reads from GuardDuty itself.
const GUARDDUTY_PRODUCT_NAME: &str = "GuardDuty";
const SECURITY_HUB_PRODUCT_NAME: &str = "Security Hub";
const SECURITY_HUB_CSPM_PRODUCT_NAME: &str = "Security Hub CSPM";

#[derive(Clone, Debug)]
struct RegionTriageRead {
    region: String,
    guardduty_active: bool,
    security_hub_active: bool,
    read_any: bool,
    guardduty_findings: Vec<GuardDutyFinding>,
    security_hub_findings: Vec<SecurityHubThreatFinding>,
    gaps: Vec<Gap>,
}

/// Raw GuardDuty and Security Hub threat-finding snapshots collected across selected Regions
/// before `finished_at` is stamped.
#[derive(Clone, Debug)]
pub(crate) struct SecurityFindingsTriageRead {
    skipped_unset_min_severity: bool,
    queried_securityhub_products: Vec<String>,
    products: ProductNames,
    regions: Vec<RegionTriageRead>,
}

/// What the run learned about the configured product names that matched no finding to triage.
#[derive(Clone, Debug, Default)]
struct ProductNames {
    /// Names that no selected Region knows.
    unknown: Vec<String>,
    /// Whether they are unknown because Security Hub is off in every selected Region.
    security_hub_off: bool,
    /// Names that could not be checked in every Region, with the first call that failed.
    unchecked: Option<(Vec<String>, String)>,
}

fn triage_sla_param_for(severity: ThreatSeverity) -> &'static Parameter {
    match severity {
        ThreatSeverity::Critical => &CRITICAL_TRIAGE_SLA_HOURS,
        ThreatSeverity::High => &HIGH_TRIAGE_SLA_HOURS,
        ThreatSeverity::Medium => &MEDIUM_TRIAGE_SLA_HOURS,
        ThreatSeverity::Low => &LOW_TRIAGE_SLA_HOURS,
    }
}

fn format_age_hours(elapsed_secs: i64) -> String {
    let hours = elapsed_secs / SECONDS_PER_HOUR;
    let rem_secs = elapsed_secs % SECONDS_PER_HOUR;
    if rem_secs == 0 {
        format!("{hours}h")
    } else {
        let mins = rem_secs / 60;
        let secs = rem_secs % 60;
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h {secs}s")
        }
    }
}

fn format_optional_ts(ts: Option<DateTime<Utc>>) -> String {
    ts.map_or_else(
        || "n/a".to_owned(),
        |dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

fn format_finding_summary(finding_type: Option<&str>, title: Option<&str>) -> String {
    let ftype = finding_type.map(str::trim).filter(|s| !s.is_empty());
    let ftitle = title.map(str::trim).filter(|s| !s.is_empty());
    match (ftype, ftitle) {
        (Some(t), Some(title)) if t != title => format!("{t} - {title}"),
        (Some(t), _) => t.to_owned(),
        (None, Some(title)) => title.to_owned(),
        (None, None) => "untitled finding".to_owned(),
    }
}

fn record_band_observation(
    bands: &mut BTreeMap<ThreatSeverity, (usize, DateTime<Utc>)>,
    severity: ThreatSeverity,
    created_at: DateTime<Utc>,
) {
    bands
        .entry(severity)
        .and_modify(|(count, oldest)| {
            *count = count.saturating_add(1);
            if created_at < *oldest {
                *oldest = created_at;
            }
        })
        .or_insert((1, created_at));
}

/// Reads active unarchived GuardDuty findings (chunked at `<= 50` IDs per `GetFindings` call)
/// and active `NEW` Security Hub threat findings across all selected Regions, reusing hoisted
/// GuardDuty detector details and Security Hub enablement results.
pub(crate) async fn read_security_findings_triage<S: Source>(
    source: &S,
    guardduty_state: &RegionalGuardDutyState,
    security_hub_by_region: &RegionalSecurityHub,
    settings: &Settings,
    deadline: Instant,
) -> SecurityFindingsTriageRead {
    let queried_securityhub_products = settings
        .names(SECURITYHUB_THREAT_PRODUCTS.key)
        .unwrap_or_default();
    let min_sev = settings
        .label(TRIAGE_MIN_SEVERITY.key)
        .and_then(|raw| ThreatSeverity::parse_label(&raw));

    if min_sev.is_none() {
        return SecurityFindingsTriageRead {
            skipped_unset_min_severity: true,
            queried_securityhub_products,
            products: ProductNames::default(),
            regions: Vec::new(),
        };
    }

    let security_hub_map: BTreeMap<&str, &Result<bool, CallError>> = security_hub_by_region
        .iter()
        .map(|(region, res)| (region.as_str(), res))
        .collect();

    let mut region_reads = Vec::with_capacity(guardduty_state.detectors_by_region.len());

    for (region, detectors_res) in &guardduty_state.detectors_by_region {
        let mut guardduty_active = false;
        let mut security_hub_active = false;
        let mut read_any = false;
        let mut guardduty_findings = Vec::new();
        let mut security_hub_findings = Vec::new();
        let mut gaps = Vec::new();

        // 1. Amazon GuardDuty unarchived findings.
        match detectors_res {
            Err(error) => gaps.push(Gap::call(GUARDDUTY_LIST_DETECTORS_CALL, *error)),
            Ok(detector_ids) => {
                read_any = true;
                for detector_id in detector_ids {
                    match guardduty_state
                        .detector_details
                        .get(&(region.clone(), detector_id.clone()))
                    {
                        None => gaps.push(Gap::call_for(
                            GUARDDUTY_GET_DETECTOR_CALL,
                            detector_id,
                            CallError::Unavailable,
                        )),
                        Some(Err(error)) => gaps.push(Gap::call_for(
                            GUARDDUTY_GET_DETECTOR_CALL,
                            detector_id,
                            *error,
                        )),
                        Some(Ok(det)) => match det.status.as_deref().map(normalize_token).as_deref() {
                            Some("enabled") => {
                                guardduty_active = true;
                                match by(
                                    deadline,
                                    all_pages(|token| {
                                        source.guardduty_finding_ids(region, &det.id, token)
                                    }),
                                )
                                .await
                                {
                                    Err(error) => gaps.push(Gap::call_for(
                                        GUARDDUTY_LIST_FINDINGS_CALL,
                                        &det.id,
                                        error,
                                    )),
                                    Ok(ids) => {
                                        let mut seen = HashSet::with_capacity(ids.len());
                                        let mut unique_ids = Vec::with_capacity(ids.len());
                                        for id in ids {
                                            let trimmed = id.trim();
                                            if !trimmed.is_empty() && seen.insert(trimmed.to_owned())
                                            {
                                                unique_ids.push(trimmed.to_owned());
                                            }
                                        }
                                        for chunk in
                                            unique_ids.chunks(GUARDDUTY_GET_FINDINGS_BATCH_MAX)
                                        {
                                            match by(
                                                deadline,
                                                source.guardduty_findings(region, &det.id, chunk),
                                            )
                                            .await
                                            {
                                                Err(error) => gaps.push(Gap::call_for(
                                                    GUARDDUTY_GET_FINDINGS_CALL,
                                                    &det.id,
                                                    error,
                                                )),
                                                Ok(batch) => {
                                                    // A listed finding that is not described
                                                    // may be overdue: it stays open.
                                                    let omitted = chunk
                                                        .iter()
                                                        .filter(|id| {
                                                            batch.iter().all(|found| &found.id != *id)
                                                        })
                                                        .count();
                                                    if omitted > 0 {
                                                        gaps.push(Gap::unreadable_for(
                                                            GUARDDUTY_GET_FINDINGS_CALL,
                                                            format!(
                                                                "{GUARDDUTY_GET_FINDINGS_CALL} for {} omitted {omitted} of the findings {GUARDDUTY_LIST_FINDINGS_CALL} named.",
                                                                det.id
                                                            ),
                                                        ));
                                                    }
                                                    guardduty_findings.extend(batch);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Some("disabled") => {}
                            _ => gaps.push(Gap::unreadable_for(
                                GUARDDUTY_GET_DETECTOR_CALL,
                                format!(
                                    "{GUARDDUTY_GET_DETECTOR_CALL} for {} returned an omitted or unrecognized detector status.",
                                    det.id
                                ),
                            )),
                        },
                    }
                }
            }
        }

        // 2. AWS Security Hub CSPM active NEW threat findings.
        match security_hub_map.get(region.as_str()).copied() {
            None => gaps.push(Gap::call(SECURITYHUB_HUB_CALL, CallError::Unavailable)),
            Some(Err(error)) => gaps.push(Gap::call(SECURITYHUB_HUB_CALL, *error)),
            Some(Ok(false)) => {
                read_any = true;
            }
            Some(Ok(true)) => {
                read_any = true;
                security_hub_active = true;
                match by(
                    deadline,
                    all_pages(|token| {
                        source.security_hub_threat_findings(
                            region,
                            &queried_securityhub_products,
                            token,
                        )
                    }),
                )
                .await
                {
                    Err(error) => gaps.push(Gap::call(SECURITYHUB_FINDINGS_CALL, error)),
                    Ok(findings) => security_hub_findings = findings,
                }
            }
        }

        region_reads.push(RegionTriageRead {
            region: region.clone(),
            guardduty_active,
            security_hub_active,
            read_any,
            guardduty_findings,
            security_hub_findings,
            gaps,
        });
    }

    let products = check_product_names(
        source,
        &queried_securityhub_products,
        &mut region_reads,
        deadline,
    )
    .await;

    SecurityFindingsTriageRead {
        skipped_unset_min_severity: false,
        queried_securityhub_products,
        products,
        regions: region_reads,
    }
}

/// Asks Security Hub about every configured product name that no finding to triage carries: whether
/// a Region offers a product of that name or ever stored a finding of it. A name that exists has
/// nothing to triage; a misspelled one must not read that way. When it cannot be found out for one
/// name, every Region with Security Hub gets a gap. With Security Hub off in every Region no name
/// is known, except GuardDuty, whose findings are read from GuardDuty.
async fn check_product_names<S: Source>(
    source: &S,
    queried: &[String],
    regions: &mut [RegionTriageRead],
    deadline: Instant,
) -> ProductNames {
    let hubs: Vec<String> = regions
        .iter()
        .filter(|read| read.security_hub_active)
        .map(|read| read.region.clone())
        .collect();
    let mut open: BTreeSet<&str> = queried
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .collect();
    for finding in regions.iter().flat_map(|read| &read.security_hub_findings) {
        if let Some(name) = finding.product_name.as_deref() {
            open.remove(name.trim());
        }
    }
    if hubs.is_empty() {
        open.remove(GUARDDUTY_PRODUCT_NAME);
        // A Region whose hub could not be read has its gap already.
        let every_hub_off = !regions.is_empty()
            && regions
                .iter()
                .flat_map(|read| &read.gaps)
                .all(|gap| gap.call != SECURITYHUB_HUB_CALL);
        if every_hub_off && !open.is_empty() {
            return ProductNames {
                unknown: open.into_iter().map(str::to_owned).collect(),
                security_hub_off: true,
                unchecked: None,
            };
        }
        return ProductNames::default();
    }
    if open.is_empty() {
        return ProductNames::default();
    }

    let mut error: Option<(&str, CallError)> = None;
    for region in &hubs {
        if open.is_empty() {
            break;
        }
        match by(
            deadline,
            all_pages(|token| source.security_hub_product_names(region, token)),
        )
        .await
        {
            Ok(known) => open.retain(|name| known.iter().all(|product| product != name)),
            Err(failed) => {
                error.get_or_insert((SECURITYHUB_PRODUCTS_CALL, failed));
            }
        }
    }
    // The product list leaves out custom products, which only their findings show.
    for region in &hubs {
        for name in open.clone() {
            match by(deadline, source.security_hub_has_findings_of(region, name)).await {
                Ok(true) => {
                    open.remove(name);
                }
                Ok(false) => {}
                Err(failed) => {
                    error.get_or_insert((SECURITYHUB_FINDINGS_CALL, failed));
                }
            }
        }
    }

    let left: Vec<String> = open.iter().map(|name| (*name).to_owned()).collect();
    match error {
        _ if left.is_empty() => ProductNames::default(),
        None => ProductNames {
            unknown: left,
            security_hub_off: false,
            unchecked: None,
        },
        Some((call, failed)) => {
            for read in regions.iter_mut().filter(|read| read.security_hub_active) {
                read.gaps.push(Gap::call(call, failed));
            }
            ProductNames {
                unknown: Vec::new(),
                security_hub_off: false,
                unchecked: Some((left, format!("{call} {}", failed.describe()))),
            }
        }
    }
}

/// Evaluates collected GuardDuty and Security Hub threat findings against the workspace's
/// per-severity triage SLAs at `finished_at`, producing a judged [`Evaluation`] suitable for
/// offline replay.
pub(crate) fn evaluate_security_findings_triage(
    read: &SecurityFindingsTriageRead,
    settings: &Settings,
    finished_at: DateTime<Utc>,
) -> Evaluation {
    let min_sev = settings
        .label(TRIAGE_MIN_SEVERITY.key)
        .and_then(|raw| ThreatSeverity::parse_label(&raw));

    let min_severity = match min_sev {
        Some(sev) if !read.skipped_unset_min_severity => sev,
        _ => {
            let mut facts = vec![fact(
                "missing-min-severity",
                TRIAGE_MIN_SEVERITY.label,
                test_settings::missing_setting_detail(&TRIAGE_MIN_SEVERITY),
                "Test settings",
            )];
            let mut blocking = vec![TRIAGE_MIN_SEVERITY.key];
            let any_sla_set = [
                ThreatSeverity::Critical,
                ThreatSeverity::High,
                ThreatSeverity::Medium,
                ThreatSeverity::Low,
            ]
            .into_iter()
            .any(|sev| triage_sla_hours_for(settings, sev).is_some());
            if !any_sla_set {
                for param in [
                    &CRITICAL_TRIAGE_SLA_HOURS,
                    &HIGH_TRIAGE_SLA_HOURS,
                    &MEDIUM_TRIAGE_SLA_HOURS,
                    &LOW_TRIAGE_SLA_HOURS,
                ] {
                    facts.push(fact(
                        format!("missing-{}", param.key),
                        param.label,
                        test_settings::missing_setting_detail(param),
                        "Test settings",
                    ));
                    blocking.push(param.key);
                }
            }
            let inputs = SecurityFindingsTriageInputs {
                queried_min_severity: None,
                queried_securityhub_products: settings
                    .names(SECURITYHUB_THREAT_PRODUCTS.key)
                    .unwrap_or_default(),
                ..Default::default()
            };
            return Evaluation::account(Outcome::InsufficientEvidence, facts)
                .setting_not_set(false, blocking)
                .with_judging(settings.clone(), to_judged_value(inputs));
        }
    };
    let missing_sla_params: Vec<&'static Parameter> = [
        ThreatSeverity::Critical,
        ThreatSeverity::High,
        ThreatSeverity::Medium,
        ThreatSeverity::Low,
    ]
    .into_iter()
    .filter(|&sev| sev >= min_severity && triage_sla_hours_for(settings, sev).is_none())
    .map(triage_sla_param_for)
    .collect();

    let allowed_products: BTreeSet<&str> = read
        .queried_securityhub_products
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();

    let mut inputs = SecurityFindingsTriageInputs {
        queried_min_severity: Some(min_severity),
        queried_securityhub_products: read.queried_securityhub_products.clone(),
        unknown_securityhub_products: read.products.unknown.clone(),
        region_count: read.regions.len(),
        regions_with_gaps: 0,
        regions_without_detector_or_hub: 0,
        unparseable_or_missing_timestamps: 0,
        unknown_severity_findings: 0,
        unrecognized_state_findings: 0,
        bands: Vec::new(),
    };
    let mut band_map: BTreeMap<ThreatSeverity, (usize, DateTime<Utc>)> = BTreeMap::new();
    let mut verdicts = Vec::with_capacity(read.regions.len());

    for region_read in &read.regions {
        let mut failures = Vec::new();
        let mut unproven = Vec::new();
        let mut info = Vec::new();
        let gaps = region_read.gaps.clone();

        if !gaps.is_empty() {
            inputs.regions_with_gaps = inputs.regions_with_gaps.saturating_add(1);
        }

        if !region_read.guardduty_active && !region_read.security_hub_active && gaps.is_empty() {
            inputs.regions_without_detector_or_hub =
                inputs.regions_without_detector_or_hub.saturating_add(1);
            unproven.push(
                "Neither Amazon GuardDuty nor AWS Security Hub CSPM is enabled in this Region (paid services)."
                    .to_owned(),
            );
        }

        let mut evaluated_gd: usize = 0;
        let mut within_sla_gd: usize = 0;

        for finding in &region_read.guardduty_findings {
            if finding.archived == Some(true) {
                continue;
            }
            let (sev, score) = match finding.severity {
                None => {
                    inputs.unknown_severity_findings =
                        inputs.unknown_severity_findings.saturating_add(1);
                    unproven.push(format!(
                        "GuardDuty finding {} omitted its numeric severity score.",
                        finding.id
                    ));
                    continue;
                }
                Some(score) if !score.is_finite() || !(0.0..=10.0).contains(&score) => {
                    inputs.unknown_severity_findings =
                        inputs.unknown_severity_findings.saturating_add(1);
                    unproven.push(format!(
                        "GuardDuty finding {} reported out-of-range severity score {score}.",
                        finding.id
                    ));
                    continue;
                }
                Some(score) if score < 1.0 => {
                    // Informational severity (< 1.0) is excluded from triage SLA evaluation.
                    continue;
                }
                Some(score) => match ThreatSeverity::from_guardduty_score(score) {
                    Some(sev) => (sev, score),
                    None => {
                        inputs.unknown_severity_findings =
                            inputs.unknown_severity_findings.saturating_add(1);
                        unproven.push(format!(
                            "GuardDuty finding {} reported unrecognized severity score {score}.",
                            finding.id
                        ));
                        continue;
                    }
                },
            };

            if sev < min_severity {
                if !finding.created_at_unparseable
                    && let Some(created_at) = finding.created_at
                    && elapsed_seconds_checked(finished_at, created_at).is_some()
                {
                    record_band_observation(&mut band_map, sev, created_at);
                    evaluated_gd = evaluated_gd.saturating_add(1);
                }
                continue;
            }

            if finding.created_at_unparseable {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "GuardDuty finding {} has an unparseable createdAt timestamp.",
                    finding.id
                ));
                continue;
            }
            let Some(created_at) = finding.created_at else {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "GuardDuty finding {} omitted its createdAt timestamp.",
                    finding.id
                ));
                continue;
            };
            let Some(elapsed_secs) = elapsed_seconds_checked(finished_at, created_at) else {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "GuardDuty finding {} reports a future createdAt timestamp ({}).",
                    finding.id,
                    created_at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
                ));
                continue;
            };

            record_band_observation(&mut band_map, sev, created_at);
            evaluated_gd = evaluated_gd.saturating_add(1);

            let Some(sla_hours) = triage_sla_hours_for(settings, sev) else {
                continue;
            };
            match exceeds_hours_checked(finished_at, created_at, i64::from(sla_hours)) {
                Some(true) => {
                    let summary = format_finding_summary(
                        finding.finding_type.as_deref(),
                        finding.title.as_deref(),
                    );
                    let resource = finding
                        .resource_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unspecified");
                    let created_str = created_at.to_rfc3339_opts(SecondsFormat::Secs, true);
                    let updated_str = format_optional_ts(finding.updated_at);
                    let age = format_age_hours(elapsed_secs);
                    let archived_flag = finding.archived.unwrap_or(false);
                    failures.push(Failure::regional("guardduty-finding", &region_read.region, &finding.id, format!(
                        "GuardDuty finding {} ({summary}; severity {score:.1} / {}; archived={archived_flag}; resource {resource}; createdAt {created_str}; updatedAt {updated_str}; age {age}) exceeds the {sla_hours}h {} triage SLA.",
                        finding.id,
                        sev.as_str(),
                        sev.as_str()
                    )));
                }
                Some(false) => {
                    within_sla_gd = within_sla_gd.saturating_add(1);
                }
                None => {
                    inputs.unparseable_or_missing_timestamps =
                        inputs.unparseable_or_missing_timestamps.saturating_add(1);
                    unproven.push(format!(
                        "GuardDuty finding {} age calculation overflowed against {sla_hours}h SLA.",
                        finding.id
                    ));
                }
            }
        }

        let mut evaluated_sh: usize = 0;
        let mut within_sla_sh: usize = 0;

        for finding in &region_read.security_hub_findings {
            if finding.has_compliance_control {
                continue;
            }
            let trimmed_product = finding
                .product_name
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty());
            if allowed_products.is_empty() {
                if trimmed_product.is_some_and(|p| {
                    p.eq_ignore_ascii_case(SECURITY_HUB_PRODUCT_NAME)
                        || p.eq_ignore_ascii_case(SECURITY_HUB_CSPM_PRODUCT_NAME)
                }) {
                    continue;
                }
            } else if !trimmed_product.is_some_and(|p| allowed_products.contains(p)) {
                continue;
            }

            if let Some(raw_state) = finding.record_state.as_deref().map(str::trim) {
                if raw_state.eq_ignore_ascii_case("archived") {
                    continue;
                }
                if !raw_state.eq_ignore_ascii_case("active") {
                    inputs.unrecognized_state_findings =
                        inputs.unrecognized_state_findings.saturating_add(1);
                    let shown = if raw_state.is_empty() {
                        "blank"
                    } else {
                        raw_state
                    };
                    unproven.push(format!(
                        "Security Hub finding {} reported unrecognized RecordState ({shown}).",
                        finding.id
                    ));
                    continue;
                }
            }
            if let Some(raw_status) = finding.workflow_status.as_deref().map(str::trim) {
                if raw_status.eq_ignore_ascii_case("notified")
                    || raw_status.eq_ignore_ascii_case("resolved")
                    || raw_status.eq_ignore_ascii_case("suppressed")
                {
                    continue;
                }
                if !raw_status.eq_ignore_ascii_case("new") {
                    inputs.unrecognized_state_findings =
                        inputs.unrecognized_state_findings.saturating_add(1);
                    let shown = if raw_status.is_empty() {
                        "blank"
                    } else {
                        raw_status
                    };
                    unproven.push(format!(
                        "Security Hub finding {} reported unrecognized Workflow.Status ({shown}).",
                        finding.id
                    ));
                    continue;
                }
            }

            let sev = match finding.severity_label.as_deref() {
                None => {
                    inputs.unknown_severity_findings =
                        inputs.unknown_severity_findings.saturating_add(1);
                    unproven.push(format!(
                        "Security Hub finding {} omitted its Severity.Label.",
                        finding.id
                    ));
                    continue;
                }
                Some(raw) if normalize_token(raw) == "informational" => continue,
                Some(raw) => match ThreatSeverity::parse_label(raw) {
                    Some(sev) => sev,
                    None => {
                        inputs.unknown_severity_findings =
                            inputs.unknown_severity_findings.saturating_add(1);
                        unproven.push(format!(
                            "Security Hub finding {} reported unrecognized Severity.Label {}.",
                            finding.id,
                            raw.trim()
                        ));
                        continue;
                    }
                },
            };

            if sev < min_severity {
                if !finding.created_at_unparseable
                    && let Some(created_at) = finding.created_at
                    && elapsed_seconds_checked(finished_at, created_at).is_some()
                {
                    record_band_observation(&mut band_map, sev, created_at);
                    evaluated_sh = evaluated_sh.saturating_add(1);
                }
                continue;
            }

            if finding.created_at_unparseable {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "Security Hub finding {} has an unparseable CreatedAt timestamp.",
                    finding.id
                ));
                continue;
            }
            let Some(created_at) = finding.created_at else {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "Security Hub finding {} omitted its CreatedAt timestamp.",
                    finding.id
                ));
                continue;
            };
            let Some(elapsed_secs) = elapsed_seconds_checked(finished_at, created_at) else {
                inputs.unparseable_or_missing_timestamps =
                    inputs.unparseable_or_missing_timestamps.saturating_add(1);
                unproven.push(format!(
                    "Security Hub finding {} reports a future CreatedAt timestamp ({}).",
                    finding.id,
                    created_at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
                ));
                continue;
            };

            record_band_observation(&mut band_map, sev, created_at);
            evaluated_sh = evaluated_sh.saturating_add(1);

            let Some(sla_hours) = triage_sla_hours_for(settings, sev) else {
                continue;
            };
            match exceeds_hours_checked(finished_at, created_at, i64::from(sla_hours)) {
                Some(true) => {
                    let product = trimmed_product.unwrap_or("threat detector");
                    let summary = format_finding_summary(
                        finding.finding_type.as_deref(),
                        finding.title.as_deref(),
                    );
                    let resource = finding
                        .resource_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unspecified");
                    let created_str = created_at.to_rfc3339_opts(SecondsFormat::Secs, true);
                    let updated_str = format_optional_ts(finding.updated_at);
                    let age = format_age_hours(elapsed_secs);
                    let label = finding
                        .severity_label
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or(sev.as_str());
                    failures.push(Failure::of(
                        format!("security-hub-finding/{}/{}", region_read.region, finding.source_digest),
                        format!("{} ({})", finding.id, region_read.region),
                        format!(
                        "Security Hub ({product}) finding {} ({summary}; severity {label}; workflow=NEW; resource {resource}; createdAt {created_str}; updatedAt {updated_str}; age {age}) exceeds the {sla_hours}h {} triage SLA.",
                        finding.id,
                        sev.as_str()
                    )));
                }
                Some(false) => {
                    within_sla_sh = within_sla_sh.saturating_add(1);
                }
                None => {
                    inputs.unparseable_or_missing_timestamps =
                        inputs.unparseable_or_missing_timestamps.saturating_add(1);
                    unproven.push(format!(
                        "Security Hub finding {} age calculation overflowed against {sla_hours}h SLA.",
                        finding.id
                    ));
                }
            }
        }

        let services = match (
            region_read.guardduty_active,
            region_read.security_hub_active,
        ) {
            (true, true) => "GuardDuty and Security Hub active",
            (true, false) => "GuardDuty active (Security Hub disabled)",
            (false, true) => "Security Hub active (GuardDuty disabled)",
            (false, false) => "neither GuardDuty nor Security Hub active",
        };
        info.push(format!(
            "{services}; min_severity={}; GuardDuty unarchived evaluated={evaluated_gd} (within SLA={within_sla_gd}); Security Hub ACTIVE/NEW threat evaluated={evaluated_sh} (within SLA={within_sla_sh}).",
            min_severity.as_str()
        ));

        verdicts.push((
            region_read.region.clone(),
            RegionVerdict::Detailed {
                failures,
                unproven,
                read: region_read.read_any,
                gaps,
                info,
            },
        ));
    }

    inputs.bands = band_map
        .into_iter()
        .map(
            |(severity, (untriaged_count, oldest_created_at))| RecordedSeverityTriageSummary {
                severity,
                untriaged_count,
                oldest_created_at,
            },
        )
        .collect();

    let mut eval = regional(
        "Security findings timely triage",
        "GuardDuty ListFindings/GetFindings and Security Hub GetFindings",
        verdicts,
    );
    if inputs.regions_without_detector_or_hub > 0
        || !missing_sla_params.is_empty()
        || !inputs.unknown_securityhub_products.is_empty()
    {
        eval.failing_resources = None;
    }
    eval.outcome = security_findings_triage_outcome(&inputs, settings, finished_at);

    if !read.products.unknown.is_empty() {
        let names = read.products.unknown.join(", ");
        let (detail, source) = if read.products.security_hub_off {
            (
                format!(
                    "Security Hub is off in every selected Region, so no finding of {names} was read. Turn Security Hub on, or take the name out of this setting."
                ),
                SECURITYHUB_HUB_CALL,
            )
        } else {
            (
                format!(
                    "Security Hub knows no product named {names} in the selected Regions and holds no finding of it. Compare the name with ProductName in Security Hub; capital letters count."
                ),
                "Security Hub DescribeProducts and GetFindings",
            )
        };
        eval.facts.push(fact(
            "unknown-security-hub-products",
            SECURITYHUB_THREAT_PRODUCTS.label,
            detail,
            source,
        ));
    }
    if let Some((names, reason)) = &read.products.unchecked {
        eval.facts.push(fact(
            "unchecked-security-hub-products",
            SECURITYHUB_THREAT_PRODUCTS.label,
            format!(
                "No finding to triage names {}, and whether Security Hub knows the name could not be checked: {reason}.",
                names.join(", ")
            ),
            "Security Hub DescribeProducts and GetFindings",
        ));
    }

    if !missing_sla_params.is_empty() {
        for param in &missing_sla_params {
            eval.facts.push(fact(
                format!("missing-{}", param.key),
                param.label,
                test_settings::missing_setting_detail(param),
                "Test settings",
            ));
        }
        if eval.outcome == Outcome::InsufficientEvidence {
            let observed_any = read.regions.iter().any(|r| r.read_any);
            eval = eval.setting_not_set(observed_any, missing_sla_params.iter().map(|p| p.key));
        }
    }

    eval.with_judging(settings.clone(), to_judged_value(inputs))
}
