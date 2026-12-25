//! Portable export size fitting for Google Cloud check results.
//!
//! Every Google Cloud rule flows through [`fit_check_result`]. When a check record already fits
//! within [`portable::MAX_BYTES`] for a maximum-length workspace ID, it is returned unchanged.
//! Otherwise observations are prioritized so coverage/evidence gaps are retained first, failing
//! observations second, and passing/informational observations are trimmed first, with a single
//! `"Not listed"` summary row counting omitted observations.

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::{
    collect::Project,
    essential_eight::{self, BACKUPDR_VAULT_IAM_CONTROLS},
    exclusions::LEFT_OUT,
    rules::{COLLECTOR_VERSION, MAX_WORKSPACE_ID, RuleEvaluation},
};
use crate::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        RuleIdentity, Target, portable,
    },
    test_settings::Settings,
};

/// Observation retention priority when trimming an oversized check record.
/// Lower values are kept first; higher values are trimmed first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    Gap = 0,
    Failing = 1,
    PassingOrInfo = 2,
}

/// Coverage, read-error, listing-gap, unreadable, indeterminate, setting-unset, and
/// insufficient-evidence observation labels kept ahead of failing and passing rows.
pub(crate) const GAP_LABELS: &[&str] = &[
    // Generic read/listing gaps
    "Not read",
    // Coverage / read-error / listing-gap labels (`rules.rs` & `critical_tests.rs`)
    "Project allow policy not read",
    "Inherited allow policy not read",
    "Bucket policy not read",
    "Cloud Run service policy not read",
    "Cloud Function policy not read",
    "Backing Cloud Run service not read",
    "Backing Cloud Run policy not read",
    "KMS key ring policy not read",
    "KMS key policy not read",
    "BigQuery dataset not read",
    "BigQuery permission missing",
    "Cloud Functions API disabled",
    "Data Access audit log types incomplete",
    "Service accounts listing incomplete",
    "Firewall listing incomplete",
    "Cloud Run locations unreachable",
    "Cloud Run region not read",
    "Cloud Run services listing incomplete",
    "Cloud Functions v2 location unreachable",
    "Cloud Functions v1 location unreachable",
    "Cloud SQL listing incomplete",
    "Cloud KMS locations unreachable",
    "Cloud KMS key rings not read",
    "Cloud KMS key rings listing incomplete",
    "Cloud KMS crypto keys not read",
    "Cloud KMS crypto keys listing incomplete",
    "BigQuery datasets listing incomplete",
    // Unreadable / unparseable / indeterminate / setting-unset / insufficient-evidence labels
    "Key age unknown",
    "Required audit log types unset",
    "Cloud Run ingress unspecified",
    "Cloud Function unreadable",
    "Cloud Functions v1/v2 cross-check mismatch",
    "Backing Cloud Run ingress unspecified",
    "Retention count unreadable",
    "KMS key ring unreadable",
    "KMS key unreadable",
    "BigQuery dataset unreadable",
    "Approved backup admins unset",
    "No BackupVaults found",
    "No active BackupVaults",
    "No backup plan associations",
    "Vulnerability report missing",
    "Unmapped CVE severity",
    "Unparseable detection time",
    "VM scan report missing",
    "Scan timestamp unreadable",
    "No finished web scan run",
    "Web scan time unreadable",
    "No active vulnerability scanner targets",
    "Upstream fix status unreadable",
    "Unmapped SCC severity",
    "SCC timestamp unreadable",
    "OS Config not reporting",
    "Empty compliance report",
    "Unknown compliance state",
    "Application control assignments unset",
    "OS inventory missing",
    "Full Windows inventory missing",
    "OS release unreadable",
    "OS end-of-support date not published",
    "Unmapped OS release",
    "No discrete OS release currency rule",
    "Referenced backup plan missing",
    "Rule backup status missing",
    "Backup timestamp unreadable",
    "First backup pending",
    "Backup state unknown",
    "Minimum backup retention unset",
    "Maximum backup age unset",
    "Restore timestamp unreadable",
    "Restore test interval unset",
    "No restore operations observed",
    "Unparseable retention duration",
    "Unparseable effectiveTime",
    "BackupVault location unreadable",
    "BackupVault CMEK requirement unset",
    "Allowed BackupVault locations unset",
    "Log sink filter could not be evaluated",
    "Application control log window unset",
    "Application control log window unreadable",
    "Log entry timestamp unreadable",
    "Blocked application control events not observed",
    "Backup buckets unset",
    "Backup bucket not found",
    "Unparseable retention period",
    "Runtime unreadable",
    "Runtime end-of-support date not published",
    "Unmapped online service runtime",
    // Security operations (`security_operations.rs`)
    "Project number unknown",
    "Threat detection service not listed",
    "Threat detection state unknown",
    // Security Command Center threat triage (`essential_eight/threat_triage.rs`)
    "No threat detector on",
    "Unmapped threat severity",
    "Threat finding time unreadable",
    "Triage setting unset",
    // Central log sinks and log-based alerts (`essential_eight/log_sinks_and_alerts.rs`)
    "Log alert policy not read",
    "Log alert policy state unknown",
    "Log analysis setting unset",
    // Log bucket locks and log administrators (`essential_eight/log_storage_protection.rs`)
    "Log bucket lock unreadable",
    "Log bucket not read",
    "Sink bucket outside the project",
    "Sink bucket retention unreadable",
    "Log protection setting unset",
];

/// Closed list of passing, exempt, and informational observation labels trimmed first.
/// Any label outside [`GAP_LABELS`] and this list defaults to [`Priority::Failing`].
pub(crate) const PASSING_OR_INFO_LABELS: &[&str] = &[
    "Key within the age limit",
    "Public on purpose",
    "Inherited roles not read",
    "Inherited policies not read",
    "Audit log configuration",
    "Exempt firewall rule",
    "Private Cloud Run service",
    "Public invoker with internal ingress",
    "Private Cloud Function",
    "Automated backups enabled",
    "Supported OS release",
    "Latest or previous OS release",
    "Supported online service runtime",
    "No running VMs",
    "No Cloud Storage backup buckets",
    "Security contact",
    "Threat detection on",
    "Running VMs",
    "Threat detectors on",
    "No open threat findings",
    "Open threat findings",
    "Central log sink",
    "Log alert policy",
    "Locked log bucket",
    "Locked sink bucket",
];

pub(crate) fn priority(obs: &Observation) -> Priority {
    if obs.key.starts_with("not-read-")
        || obs.label == LEFT_OUT
        || GAP_LABELS.contains(&obs.label.as_str())
    {
        Priority::Gap
    } else if PASSING_OR_INFO_LABELS.contains(&obs.label.as_str()) {
        Priority::PassingOrInfo
    } else {
        Priority::Failing
    }
}

fn unique_summary_key(observations: &[Observation]) -> String {
    let exists = |candidate: &str| observations.iter().any(|obs| obs.key == candidate);
    if !exists("omitted-observations") {
        return "omitted-observations".to_owned();
    }
    if !exists("omitted-observations-summary") {
        return "omitted-observations-summary".to_owned();
    }
    for index in 1usize.. {
        let candidate = format!("omitted-observations-summary-{index}");
        if !exists(&candidate) {
            return candidate;
        }
    }
    unreachable!("usize range is larger than any Vec<Observation>")
}

struct CheckContext<'a> {
    rule: &'a RuleIdentity,
    project: &'a Project,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
}

fn valid_blocking_settings<'a>(
    blocking_settings: &[&'a str],
    coverage: &Coverage,
    settings: Option<&Settings>,
) -> Vec<&'a str> {
    if !coverage.reasons().contains(&CoverageReason::SettingNotSet) {
        return Vec::new();
    }
    let mut keys = Vec::new();
    for &key in blocking_settings {
        if key.is_empty() || keys.contains(&key) {
            continue;
        }
        if let Some(settings) = settings
            && settings.get(key).is_none()
        {
            continue;
        }
        keys.push(key);
    }
    keys
}

/// Insufficient-evidence fallback when even the smallest trimmed form of a check record cannot fit
/// within [`portable::MAX_BYTES`].
fn export_too_large(
    ctx: &CheckContext<'_>,
    coverage: &Coverage,
    settings: Option<&Settings>,
    blocking_settings: &[&'static str],
    has_judged: bool,
) -> CheckResult {
    let mut base = CheckResult::new(
        Collection {
            rule: *ctx.rule,
            target: Target {
                id: ctx.project.id.clone(),
                name: ctx.project.name.clone(),
            },
            run: CollectionRun {
                requested_scope: vec![ctx.project.id.clone()],
                window_from: None,
                as_of: ctx.finished_at,
                collector_version: COLLECTOR_VERSION,
                started_at: ctx.started_at,
                finished_at: ctx.finished_at,
            },
            coverage: coverage.clone(),
        },
        Outcome::InsufficientEvidence,
        vec![Observation {
            key: "evidence-gap-export-size".to_owned(),
            label: "Evidence gap".to_owned(),
            detail: "The check record could not fit in one portable export even after omitting optional observations, so the check could not be judged for offline replay.".to_owned(),
            source: format!("Google Cloud, project {}", ctx.project.id),
            observed_at: ctx.finished_at,
        }],
        format!(
            "{} in Google Cloud project {} could not fit in one portable export.",
            ctx.rule.title, ctx.project.name
        ),
    );
    if has_judged {
        base = base.with_judged(essential_eight::unreadable_judged(
            "check record exceeds portable export size limit",
        ));
    }
    if let Some(params) = essential_eight::rule_parameters(ctx.rule.id)
        && (settings.is_some() || has_judged)
    {
        if let Some(recorded) = settings
            && recorded.conforms(params)
        {
            let mut candidate = base.clone().with_settings(recorded.clone());
            let valid_blocking =
                valid_blocking_settings(blocking_settings, coverage, Some(recorded));
            if !valid_blocking.is_empty() {
                candidate = candidate.with_blocking_settings(valid_blocking);
            }
            if portable::fits(MAX_WORKSPACE_ID, &candidate) {
                return candidate;
            }
        }
        let defaults = Settings::defaults(params);
        let mut fallback = base.with_settings(defaults.clone());
        let valid_blocking = valid_blocking_settings(blocking_settings, coverage, Some(&defaults));
        if !valid_blocking.is_empty() {
            fallback = fallback.with_blocking_settings(valid_blocking);
        }
        return fallback;
    }
    let valid_blocking = valid_blocking_settings(blocking_settings, coverage, None);
    if !valid_blocking.is_empty() {
        base = base.with_blocking_settings(valid_blocking);
    }
    base
}

/// Builds a [`CheckResult`] for `rule_eval` guaranteed to fit within [`portable::MAX_BYTES`] for
/// any valid workspace ID.
pub(crate) fn fit_check_result(
    rule: &RuleIdentity,
    project: &Project,
    rule_eval: RuleEvaluation,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let ctx = CheckContext {
        rule,
        project,
        started_at,
        finished_at,
    };
    let RuleEvaluation {
        evaluation,
        settings,
        blocking_settings,
        judged,
    } = rule_eval;
    let mut observations: Vec<Observation> = evaluation
        .facts
        .into_iter()
        .map(|fact| Observation {
            key: fact.key,
            label: fact.label.to_owned(),
            detail: fact.detail,
            source: format!("{}, project {}", fact.source, project.id),
            observed_at: finished_at,
        })
        .collect();
    let build = |obs: Vec<Observation>, judged_override: Option<&Value>| {
        let mut result = CheckResult::new(
            Collection {
                rule: *ctx.rule,
                target: Target {
                    id: ctx.project.id.clone(),
                    name: ctx.project.name.clone(),
                },
                run: CollectionRun {
                    requested_scope: vec![ctx.project.id.clone()],
                    window_from: None,
                    as_of: ctx.finished_at,
                    collector_version: COLLECTOR_VERSION,
                    started_at: ctx.started_at,
                    finished_at: ctx.finished_at,
                },
                coverage: evaluation.coverage.clone(),
            },
            evaluation.outcome,
            obs,
            format!(
                "{} in Google Cloud project {}.",
                ctx.rule.title, ctx.project.name
            ),
        );
        if let Some(settings) = &settings {
            result = result.with_settings(settings.clone());
        }
        if !blocking_settings.is_empty() {
            result = result.with_blocking_settings(blocking_settings.iter().copied());
        }
        if let Some(judged) = judged_override {
            result = result.with_judged(judged.clone());
        }
        result
    };

    let whole = build(observations.clone(), judged.as_ref());
    if portable::fits(MAX_WORKSPACE_ID, &whole) {
        return whole;
    }

    observations.sort_by_key(priority);
    let summary_key = unique_summary_key(&observations);
    let is_backupdr_vault_iam = ctx.rule.id == BACKUPDR_VAULT_IAM_CONTROLS.id;
    let gap_count = observations
        .iter()
        .take_while(|obs| priority(obs) == Priority::Gap)
        .count();
    let priority_count = observations
        .iter()
        .take_while(|obs| priority(obs) != Priority::PassingOrInfo)
        .count();
    let min_non_starved = if priority_count > 0 {
        gap_count + usize::from(priority_count > gap_count)
    } else if !observations.is_empty() {
        1
    } else {
        0
    };

    let keeping = |kept: usize, judged_override: Option<&Value>| {
        let mut obs: Vec<Observation> = observations.iter().take(kept).cloned().collect();
        let omitted = observations.len().saturating_sub(kept);
        if omitted > 0 {
            let noun = if omitted == 1 {
                "observation"
            } else {
                "observations"
            };
            obs.push(Observation {
                key: summary_key.clone(),
                label: "Not listed".to_owned(),
                detail: format!(
                    "{omitted} additional {noun} omitted so the record fits in one export."
                ),
                source: format!("Google Cloud, project {}", ctx.project.id),
                observed_at: ctx.finished_at,
            });
        }
        build(obs, judged_override)
    };

    let fit_observations = |judged_override: Option<&Value>| -> Option<(usize, CheckResult)> {
        let all = keeping(observations.len(), judged_override);
        if portable::fits(MAX_WORKSPACE_ID, &all) {
            return Some((observations.len(), all));
        }
        let smallest = keeping(0, judged_override);
        if !portable::fits(MAX_WORKSPACE_ID, &smallest) {
            return None;
        }
        let mut low = 0usize;
        let mut high = observations.len();
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if portable::fits(MAX_WORKSPACE_ID, &keeping(mid, judged_override)) {
                low = mid;
            } else {
                high = mid;
            }
        }
        Some((low, keeping(low, judged_override)))
    };

    let fit_trimmed_backupdr_vault_iam = |judged_value: &Value, keep_unapproved: usize| {
        let trimmed_judged = essential_eight::trim_backupdr_vault_iam_judged(
            judged_value,
            settings.as_ref(),
            keep_unapproved,
        )?;
        fit_observations(Some(&trimmed_judged))
    };

    if let Some((kept, result)) = fit_observations(judged.as_ref()) {
        let starved = kept < priority_count || (kept == 0 && !observations.is_empty());
        if !starved || !is_backupdr_vault_iam {
            return result;
        }
        if let Some(judged_value) = &judged {
            if let Some((kept_1, result_1)) = fit_trimmed_backupdr_vault_iam(judged_value, 1) {
                if kept_1 >= min_non_starved {
                    if kept_1 > kept {
                        return result_1;
                    }
                    return result;
                }
                if let Some((kept_0, result_0)) = fit_trimmed_backupdr_vault_iam(judged_value, 0)
                    && kept_0 > kept_1.max(kept)
                {
                    return result_0;
                }
                if kept_1 > kept {
                    return result_1;
                }
            } else if kept < min_non_starved
                && let Some((kept_0, result_0)) = fit_trimmed_backupdr_vault_iam(judged_value, 0)
                && kept_0 > kept
            {
                return result_0;
            }
        }
        return result;
    }

    if is_backupdr_vault_iam && let Some(judged_value) = &judged {
        if let Some((kept_1, result_1)) = fit_trimmed_backupdr_vault_iam(judged_value, 1) {
            if kept_1 >= min_non_starved {
                return result_1;
            }
            if let Some((kept_0, result_0)) = fit_trimmed_backupdr_vault_iam(judged_value, 0)
                && kept_0 > kept_1
            {
                return result_0;
            }
            return result_1;
        }
        if let Some((_, result_0)) = fit_trimmed_backupdr_vault_iam(judged_value, 0) {
            return result_0;
        }
    }

    export_too_large(
        &ctx,
        &evaluation.coverage,
        settings.as_ref(),
        &blocking_settings,
        judged.is_some(),
    )
}

#[cfg(test)]
mod tests;
