//! Network, TLS, encryption, backup, resource policy, alerting, and cluster hardening rules
//! (rules 12–25).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Days, Duration, Utc};

use super::{
    BackupCopySetting, BackupPolicyItem, BackupSnapshot, Cluster, EvalCtx, Facts, GroupData,
    RestoreJob, RestoreScopeLevel, SourceError, access_entry, access_rules::project_scope, catalog,
    cidr_prefix_length, coverage_reason, error_detail, major_minor_version, resource, slug,
};
use crate::connector_contract::{CheckResult, Coverage, CoverageReason, CoverageState, Outcome};

/// Documented Atlas Infinite included continuous cloud backup / PITR window in days (24 hours)
/// when `backupEnabled` (Additional Backup Retention) is `false`:
/// <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>
/// (`ClusterDescription20240805.backupEnabled`).
const ATLAS_INFINITE_INCLUDED_WINDOW_DAYS: u32 = 1;

/// Rule 12: `mongodb-atlas-ip-access-list-no-wildcard`.
pub(super) fn eval_ip_access_list_no_wildcard(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = ctx
        .inputs
        .groups
        .iter()
        .any(|group| group.ip_access_list_error.is_none() || !group.ip_access_list.is_empty());

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let min_prefix = ctx
        .params
        .min_allowed_cidr_prefix_length
        .unwrap_or(catalog::DEFAULT_MIN_ALLOWED_CIDR_PREFIX_LENGTH);
    let exceptions: BTreeSet<&str> = ctx
        .params
        .approved_cidr_exceptions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();

    let mut violations = 0usize;
    let mut total_entries = 0usize;

    for group in &ctx.inputs.groups {
        if let Some(error) = group.ip_access_list_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-access-list-{}", slug(&group.id)),
                "Project IP access list unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/accessList", group.id),
                ),
                catalog::SOURCE,
            );
            continue;
        }
        for entry in &group.ip_access_list {
            total_entries = total_entries.saturating_add(1);
            let Some(cidr) = entry.cidr_block.as_deref() else {
                continue;
            };
            let key_pair = format!(
                "{}:{}",
                group.id.to_ascii_lowercase(),
                cidr.trim().to_ascii_lowercase()
            );
            if exceptions.contains(key_pair.as_str()) {
                continue;
            }
            if let Some(prefix) = cidr_prefix_length(cidr)
                && prefix < min_prefix
            {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    access_entry("ip-access-list", &group.id, cidr),
                    format!("broad-cidr-{}-{}", slug(&group.id), slug(cidr)),
                    "Unapproved broad IP access list CIDR",
                    format!(
                        "Project {} ({}) allows CIDR {cidr} (prefix /{prefix} < /{min_prefix}).",
                        group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/accessList",
                );
            }
        }
    }

    facts.push_pinned(
        "summary",
        "Project IP access list summary",
        format!(
            "Checked {total_entries} IP access list entry/entries across {} project(s) with minimum prefix /{min_prefix}; {violations} violation(s).",
            ctx.inputs.groups.len()
        ),
        catalog::SOURCE,
    );

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => {
            format!("No project IP access list entry allows a CIDR broader than /{min_prefix}.")
        }
        Outcome::Failed => format!(
            "Found {violations} unapproved wildcard or overly broad CIDR entry/entries in project IP access lists."
        ),
        _ => "Project IP access lists could not be read in full.".to_owned(),
    };
    ctx.finish(
        catalog::IP_ACCESS_LIST_NO_WILDCARD,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 13: `mongodb-atlas-tls-min-version-and-ciphers`.
pub(super) fn eval_tls_min_version_and_ciphers(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let required_tls = ctx
        .params
        .minimum_tls_protocol
        .as_deref()
        .unwrap_or(catalog::DEFAULT_MINIMUM_TLS_PROTOCOL);
    let required_rank = tls_rank(required_tls).unwrap_or(2);
    let approved_ciphers: Option<BTreeSet<&str>> = ctx
        .params
        .approved_custom_ciphers
        .as_ref()
        .map(|list| list.iter().map(String::as_str).collect());

    let mut violations = 0usize;
    let mut undecided = 0usize;
    let mut evaluated = 0usize;
    let mut out_of_licence = 0usize;
    let mut blocking_settings: Vec<&str> = Vec::new();

    for group in &ctx.inputs.groups {
        for flex in &group.flex_clusters {
            out_of_licence = out_of_licence.saturating_add(1);
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_gap(
                format!("tier-flex-{}-{}", slug(&group.id), slug(&flex.name)),
                "Flex cluster lacks processArgs",
                format!(
                    "Flex cluster {} in project {} does not expose processArgs (Atlas enforces TLS 1.2+ by default).",
                    flex.name, group.name
                ),
                "GET /api/atlas/v2/groups/{groupId}/flexClusters",
            );
        }

        for cluster in &group.clusters {
            if cluster.is_free_or_shared() {
                out_of_licence = out_of_licence.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Free/shared cluster lacks processArgs",
                    format!(
                        "Cluster {} ({}) in project {} does not support processArgs (requires M10+ dedicated tier).",
                        cluster.name, cluster.tier, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.is_unknown_tier() {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster tier unknown",
                    format!(
                        "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                        cluster.name, group.name, cluster.tier
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.paused {
                facts.push(
                    format!("paused-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Paused cluster skipped",
                    format!(
                        "Cluster {} in project {} is paused and cannot be judged for active TLS configuration.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if let Some(error) = cluster.process_args_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-procargs-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster processArgs unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/clusters/{}/processArgs",
                            group.id, cluster.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }
            let Some(args) = &cluster.process_args else {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!(
                        "missing-procargs-{}-{}",
                        slug(&group.id),
                        slug(&cluster.name)
                    ),
                    "Cluster processArgs missing",
                    format!(
                        "Cluster {} in project {} did not return processArgs.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                );
                continue;
            };

            evaluated = evaluated.saturating_add(1);
            // Atlas OpenAPI v2 `ClusterDescriptionProcessArgs20240805.minimumEnabledTlsProtocol`
            // (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>): optional enum
            // `["TLS1_2", "TLS1_3"]` (`TLS1_0`/`TLS1_1` remain recognized defensively in
            // `tls_rank` for legacy or unexpected payloads). Absent or unrecognized/future
            // versions emit `NotStated` rather than falsely failing or passing.
            let actual_tls = args
                .minimum_enabled_tls_protocol
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match actual_tls.and_then(tls_rank) {
                Some(rank) if rank < required_rank => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("tls-version-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "TLS version below minimum",
                        format!(
                            "Cluster {} in project {} has minimumEnabledTlsProtocol='{}' (required >= {required_tls}).",
                            cluster.name,
                            group.name,
                            actual_tls.unwrap_or_default()
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
                Some(_) => {
                    facts.push(
                        format!("tls-version-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "TLS version meets minimum",
                        format!(
                            "Cluster {} in project {} enforces {} (required >= {required_tls}).",
                            cluster.name,
                            group.name,
                            actual_tls.unwrap_or_default()
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("tls-version-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "TLS minimum version omitted or unrecognized",
                        format!(
                            "Cluster {} in project {} reported minimumEnabledTlsProtocol={:?}, which cannot be ranked against {required_tls}.",
                            cluster.name, group.name, args.minimum_enabled_tls_protocol
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
            }

            // Atlas OpenAPI v2 `ClusterDescriptionProcessArgs20240805.tlsCipherConfigMode`
            // (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>): optional (`DEFAULT`
            // or `CUSTOM`). Fail-closed 3VL: pass only on explicit `DEFAULT` with empty custom
            // cipher lists or `CUSTOM` with non-empty approved cipher suites; infer `CUSTOM` when
            // custom cipher lists are non-empty; otherwise emit `SourceUnavailable`.
            let custom_ciphers: Vec<&str> = args
                .custom_openssl_cipher_config_tls12
                .iter()
                .chain(args.custom_openssl_cipher_config_tls13.iter())
                .map(String::as_str)
                .map(str::trim)
                .filter(|suite| !suite.is_empty())
                .collect();
            let has_custom_lists = !custom_ciphers.is_empty();
            let raw_mode = args
                .tls_cipher_config_mode
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_ascii_uppercase);
            let effective_mode = match raw_mode.as_deref() {
                Some("DEFAULT") if !has_custom_lists => Some("DEFAULT"),
                Some("DEFAULT") => {
                    coverage = coverage.and(true, CoverageReason::Contradictory);
                    facts.push_gap(
                        format!("tls-cipher-conflict-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Contradictory TLS cipher configuration",
                        format!(
                            "Cluster {} in project {} reported tlsCipherConfigMode=DEFAULT together with non-empty custom cipher lists.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                    None
                }
                Some("CUSTOM") => Some("CUSTOM"),
                None if has_custom_lists => Some("CUSTOM"),
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!(
                            "tls-cipher-missing-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "TLS cipher mode omitted",
                        format!(
                            "Cluster {} in project {} omitted tlsCipherConfigMode in processArgs.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                    None
                }
                Some(other) => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("tls-cipher-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Unrecognized TLS cipher mode",
                        format!(
                            "Cluster {} in project {} reported unrecognized tlsCipherConfigMode='{other}'.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                    None
                }
            };

            if effective_mode == Some("CUSTOM") {
                match ctx.params.allow_custom_cipher_config {
                    Some(false) => {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("cluster", &[&cluster.id], &cluster.name),
                            format!("tls-cipher-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Custom TLS cipher config disallowed",
                            format!(
                                "Cluster {} in project {} uses custom TLS cipher configuration while allowCustomCipherConfig is false.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                        );
                    }
                    Some(true) => {
                        if !has_custom_lists {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "tls-cipher-empty-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Custom TLS cipher suites omitted or empty",
                                format!(
                                    "Cluster {} in project {} reported tlsCipherConfigMode=CUSTOM without any customOpensslCipherConfigTls12 or customOpensslCipherConfigTls13 cipher suites.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                            );
                            continue;
                        }
                        let Some(approved) = approved_ciphers.as_ref() else {
                            undecided = undecided.saturating_add(1);
                            let observed = coverage.state() != CoverageState::Unknown;
                            coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                            if !blocking_settings.contains(&"Approved custom ciphers") {
                                blocking_settings.push("Approved custom ciphers");
                            }
                            facts.push_gap(
                                format!(
                                    "missing-ciphers-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Approved custom ciphers unset",
                                format!(
                                    "Cluster {} uses CUSTOM ciphers; set approvedCustomCiphers to validate configured suites.",
                                    cluster.name
                                ),
                                "Open Compliance parameters",
                            );
                            continue;
                        };
                        let bad: Vec<&str> = custom_ciphers
                            .iter()
                            .copied()
                            .filter(|suite| !approved.contains(suite))
                            .collect();
                        if !bad.is_empty() {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!("tls-cipher-{}-{}", slug(&group.id), slug(&cluster.name)),
                                "Unapproved custom TLS cipher suites",
                                format!(
                                    "Cluster {} in project {} configures unapproved cipher(s): {}.",
                                    cluster.name,
                                    group.name,
                                    bad.join(", ")
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                            );
                        }
                    }
                    None => {
                        undecided = undecided.saturating_add(1);
                        let observed = coverage.state() != CoverageState::Unknown;
                        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                        if !blocking_settings.contains(&"Allow custom cipher configuration") {
                            blocking_settings.push("Allow custom cipher configuration");
                        }
                        facts.push_gap(
                            format!(
                                "missing-allow-custom-{}-{}",
                                slug(&group.id),
                                slug(&cluster.name)
                            ),
                            "Custom cipher policy unset",
                            format!(
                                "Cluster {} uses custom TLS cipher configuration; set allowCustomCipherConfig to judge it.",
                                cluster.name
                            ),
                            "Open Compliance parameters",
                        );
                    }
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if undecided > 0 || evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {evaluated} dedicated M10+ cluster(s) enforce >= {required_tls} and approved cipher suites."
        ),
        Outcome::Failed => format!(
            "TLS and cipher configuration check found {violations} violation(s) across {evaluated} dedicated cluster(s)."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ => format!(
            "TLS configuration could not be verified for all clusters ({evaluated} M10+ evaluated, {out_of_licence} Free/Flex out of licence)."
        ),
    };
    ctx.finish_with_blocking_settings(
        catalog::TLS_MIN_VERSION_AND_CIPHERS,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
        &blocking_settings,
    )
}

fn tls_rank(value: &str) -> Option<u8> {
    match value.trim().to_ascii_uppercase().as_str() {
        "TLS1_0" => Some(0),
        "TLS1_1" => Some(1),
        "TLS1_2" => Some(2),
        "TLS1_3" => Some(3),
        _ => None,
    }
}

/// Rule 14: `mongodb-atlas-cloud-backups-enabled`.
pub(super) fn eval_cloud_backups_enabled(ctx: &EvalCtx<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        catalog::CLOUD_BACKUPS_ENABLED_V1
    } else {
        catalog::CLOUD_BACKUPS_ENABLED
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let Some(max_age_hours) = ctx.params.max_snapshot_age_hours else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-max-snapshot-age",
            "Snapshot freshness threshold unset",
            "Set maxSnapshotAgeHours to evaluate Cloud Backup snapshot recency.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cloud Backups check waits for maxSnapshotAgeHours to be configured.".to_owned(),
            &["Maximum snapshot age"],
        );
    };

    let now = ctx.inputs.observed_at;
    let max_age = Duration::try_hours(i64::from(max_age_hours)).unwrap_or(Duration::MAX);
    let mut violations = 0usize;
    let mut undecided = 0usize;
    let mut evaluated = 0usize;
    let mut infinite_continuous_only = 0usize;

    for group in &ctx.inputs.groups {
        for cluster in &group.clusters {
            if cluster.is_unknown_tier() {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster tier unknown",
                    format!(
                        "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                        cluster.name, group.name, cluster.tier
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.is_free_or_shared() && cluster.backup_enabled != Some(true) {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Free cluster without paid backup add-on",
                    format!(
                        "Free/shared cluster {} ({}) in project {} does not include Cloud Backups (requires Flex or M10+ dedicated).",
                        cluster.name, cluster.tier, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.paused {
                facts.push(
                    format!("paused-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Paused cluster skipped",
                    format!(
                        "Cluster {} in project {} is paused; Atlas pauses Cloud Backups while paused.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            evaluated = evaluated.saturating_add(1);
            if !v1 && cluster.is_infinite() {
                // Atlas OpenAPI v2 `ClusterDescription20240805.backupEnabled` / `pitEnabled`:
                // continuous cloud backups always run on Atlas Infinite clusters (included 24-hour
                // window), and `backupEnabled: false` disables only Additional Backup Retention.
                if cluster.backup_enabled == Some(false) && cluster.pit_enabled != Some(false) {
                    facts.push(
                        format!(
                            "infinite-additional-retention-off-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Atlas Infinite Additional Backup Retention disabled",
                        format!(
                            "Atlas Infinite cluster {} in project {} has backupEnabled = false, which disables only Additional Backup Retention while always-on 24-hour continuous cloud backups remain active.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }
                if let Some(error) = cluster.backup_snapshots_error {
                    coverage = coverage.and(true, coverage_reason(error));
                    facts.push_gap(
                        format!("gap-snapshots-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Cluster snapshots unreadable",
                        error_detail(
                            error,
                            catalog::GROUP_READ_ONLY,
                            &format!(
                                "GET /api/atlas/v2/groups/{}/clusters/{}/backup/snapshots",
                                group.id, cluster.name
                            ),
                        ),
                        catalog::SOURCE,
                    );
                    continue;
                }
                if !cluster.backup_snapshots.is_empty() {
                    evaluate_snapshot_freshness(
                        &mut facts,
                        &mut violations,
                        &group.id,
                        &group.name,
                        &cluster.id,
                        &cluster.name,
                        &cluster.backup_snapshots,
                        now,
                        max_age,
                        max_age_hours,
                        false,
                    );
                } else if cluster.pit_enabled == Some(false) {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!(
                            "infinite-backup-off-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Atlas Infinite continuous backups disabled",
                        format!(
                            "Atlas Infinite cluster {} in project {} returned no snapshots and reported pitEnabled = false.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                } else {
                    infinite_continuous_only = infinite_continuous_only.saturating_add(1);
                    facts.push(
                        format!(
                            "infinite-backup-ok-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Atlas Infinite continuous backups active",
                        format!(
                            "Atlas Infinite cluster {} in project {} runs always-on continuous cloud backups (included 24-hour window).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }
                continue;
            }
            match cluster.backup_enabled {
                Some(true) => {}
                Some(false) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("backup-off-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Cloud Backups disabled",
                        format!(
                            "Dedicated cluster {} in project {} has backupEnabled = false.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                    continue;
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("backup-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Cluster backupEnabled omitted",
                        format!(
                            "Cluster {} in project {} omitted backupEnabled.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                    continue;
                }
            }
            if let Some(error) = cluster.backup_snapshots_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-snapshots-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster snapshots unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/clusters/{}/backup/snapshots",
                            group.id, cluster.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }
            if cluster.backup_snapshots.is_empty() && is_new(cluster.create_date, now) {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::TooEarly);
                facts.push_gap(
                    format!("young-cluster-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "New cluster without a snapshot yet",
                    format!(
                        "Cluster {} in project {} is less than {FIRST_SNAPSHOT_HOURS} hours old and has no snapshot yet.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            evaluate_snapshot_freshness(
                &mut facts,
                &mut violations,
                &group.id,
                &group.name,
                &cluster.id,
                &cluster.name,
                &cluster.backup_snapshots,
                now,
                max_age,
                max_age_hours,
                false,
            );
        }

        for flex in &group.flex_clusters {
            if is_new(flex.create_date, now) {
                undecided = undecided.saturating_add(1);
                coverage = coverage.and(true, CoverageReason::TooEarly);
                facts.push_gap(
                    format!("young-flex-{}-{}", slug(&group.id), slug(&flex.name)),
                    "New Flex cluster (< 24h)",
                    format!(
                        "Flex cluster {} in project {} is less than 24 hours old (first daily Flex snapshot begins after 24h).",
                        flex.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                );
                continue;
            }
            evaluated = evaluated.saturating_add(1);
            match flex.backup_enabled {
                Some(true) => {}
                Some(false) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&flex.id], &flex.name),
                        format!("flex-backup-off-{}-{}", slug(&group.id), slug(&flex.name)),
                        "Flex backups disabled",
                        format!(
                            "Flex cluster {} in project {} has backupSettings.enabled = false.",
                            flex.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                    );
                    continue;
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!(
                            "flex-backup-missing-{}-{}",
                            slug(&group.id),
                            slug(&flex.name)
                        ),
                        "Flex backupSettings.enabled omitted",
                        format!(
                            "Flex cluster {} in project {} omitted backupSettings.enabled.",
                            flex.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                    );
                    continue;
                }
            }
            if let Some(error) = flex.backup_snapshots_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!(
                        "gap-flex-snapshots-{}-{}",
                        slug(&group.id),
                        slug(&flex.name)
                    ),
                    "Flex snapshots unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/flexClusters/{}/backup/snapshots",
                            group.id, flex.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }
            evaluate_snapshot_freshness(
                &mut facts,
                &mut violations,
                &group.id,
                &group.name,
                &flex.id,
                &flex.name,
                &flex.backup_snapshots,
                now,
                max_age,
                max_age_hours,
                true,
            );
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if undecided > 0 || evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed if infinite_continuous_only == evaluated => format!(
            "All {evaluated} eligible Atlas Infinite cluster(s) run always-on 24-hour continuous cloud backups."
        ),
        Outcome::Passed if infinite_continuous_only > 0 => format!(
            "All {evaluated} eligible dedicated/Flex cluster(s) have active Cloud Backups ({infinite_continuous_only} on Atlas Infinite always-on 24-hour continuous backups; remaining verified with completed snapshots within {max_age_hours}h)."
        ),
        Outcome::Passed => format!(
            "All {evaluated} eligible dedicated/Flex cluster(s) have Cloud Backups enabled with a completed snapshot within {max_age_hours}h."
        ),
        Outcome::Failed => format!(
            "Cloud Backups check found {violations} violation(s) across {evaluated} cluster(s)."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ => "Cloud Backups could not be confirmed for all clusters (Free M0 tier gate, <24h Flex, paused, omitted flag, or read error).".to_owned(),
    };
    ctx.finish(rule, scope, None, coverage, outcome, facts, description)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_snapshot_freshness(
    facts: &mut super::Facts,
    violations: &mut usize,
    group_id: &str,
    group_name: &str,
    cluster_id: &str,
    cluster_name: &str,
    snapshots: &[BackupSnapshot],
    now: DateTime<Utc>,
    max_age: Duration,
    max_age_hours: u32,
    is_flex: bool,
) {
    let latest = snapshots
        .iter()
        .max_by_key(|snap| snap.finish_time.or(snap.created_at));
    if latest.is_some_and(|snap| snap.status.eq_ignore_ascii_case("failed")) {
        *violations = violations.saturating_add(1);
        facts.push_failure(
            resource("cluster", &[cluster_id], cluster_name),
            format!("snap-failed-{}-{}", slug(group_id), slug(cluster_name)),
            "Latest backup snapshot failed",
            format!(
                "Latest backup snapshot on cluster {cluster_name} in project {group_name} has status FAILED."
            ),
            catalog::SOURCE,
        );
        return;
    }
    let has_recent = snapshots.iter().any(|snap| {
        if !snap.status.eq_ignore_ascii_case("completed") {
            return false;
        }
        let ts = if is_flex {
            snap.finish_time.or(snap.created_at)
        } else {
            snap.created_at.or(snap.finish_time)
        };
        let fresh = ts.is_some_and(|at| now.signed_duration_since(at) <= max_age);
        let unexpired = snap.expires_at.is_none_or(|exp| exp > now);
        fresh && unexpired
    });
    if !has_recent {
        *violations = violations.saturating_add(1);
        facts.push_failure(
            resource("cluster", &[cluster_id], cluster_name),
            format!("snap-stale-{}-{}", slug(group_id), slug(cluster_name)),
            "No recent completed snapshot",
            format!(
                "Cluster {cluster_name} in project {group_name} has no unexpired completed snapshot within {max_age_hours}h."
            ),
            catalog::SOURCE,
        );
    } else {
        facts.push(
            format!("snap-ok-{}-{}", slug(group_id), slug(cluster_name)),
            "Recent completed snapshot",
            format!(
                "Cluster {cluster_name} in project {group_name} has a completed snapshot within {max_age_hours}h."
            ),
            catalog::SOURCE,
        );
    }
}

/// Rule 15: `mongodb-atlas-supported-mongodb-version`.
pub(super) fn eval_supported_mongodb_version(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let observed_any_versions = ctx.inputs.groups.iter().any(|group| {
        group.supported_mongodb_versions_error.is_none()
            || !group.supported_mongodb_versions.is_empty()
    });
    let mut violations = 0usize;
    let mut evaluated = 0usize;

    for group in &ctx.inputs.groups {
        if let Some(error) = group.supported_mongodb_versions_error {
            coverage = coverage.and(observed_any_versions, coverage_reason(error));
            facts.push_gap(
                format!("gap-versions-{}", slug(&group.id)),
                "Supported MongoDB versions unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/mongoDBVersions", group.id),
                ),
                catalog::SOURCE,
            );
            continue;
        }
        let supported: BTreeSet<String> = group
            .supported_mongodb_versions
            .iter()
            .filter_map(|version| major_minor_version(version))
            .collect();

        for cluster in &group.clusters {
            if cluster.paused {
                continue;
            }
            evaluated = evaluated.saturating_add(1);
            if cluster.is_infinite()
                || cluster
                    .version_release_system
                    .as_deref()
                    .is_some_and(|sys| sys.eq_ignore_ascii_case("CONTINUOUS"))
            {
                facts.push(
                    format!("ver-ok-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster uses continuous upgrades",
                    format!(
                        "Cluster {} in project {} uses continuous/Atlas Infinite automatic upgrades.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            let major = cluster
                .mongo_db_major_version
                .as_deref()
                .and_then(major_minor_version)
                .or_else(|| {
                    cluster
                        .mongo_db_version
                        .as_deref()
                        .and_then(major_minor_version)
                });
            match major {
                Some(ref version) if supported.contains(version) => facts.push(
                    format!("ver-ok-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Supported MongoDB version",
                    format!(
                        "Cluster {} in project {} runs supported MongoDB {version}.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/mongoDBVersions",
                ),
                Some(ref version) if !supported.is_empty() => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("ver-eol-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Unsupported MongoDB version",
                        format!(
                            "Cluster {} in project {} runs MongoDB {version}, absent from supported versions {:?}.",
                            cluster.name, group.name, group.supported_mongodb_versions
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/mongoDBVersions",
                    );
                }
                _ => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("ver-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "MongoDB version missing",
                        format!(
                            "Could not compare MongoDB version for cluster {} in project {}.",
                            cluster.name, group.name
                        ),
                        catalog::SOURCE,
                    );
                }
            }
        }

        for flex in &group.flex_clusters {
            evaluated = evaluated.saturating_add(1);
            if flex
                .version_release_system
                .as_deref()
                .is_some_and(|sys| sys.eq_ignore_ascii_case("CONTINUOUS"))
            {
                facts.push(
                    format!("ver-flex-ok-{}-{}", slug(&group.id), slug(&flex.name)),
                    "Flex cluster uses continuous upgrades",
                    format!(
                        "Flex cluster {} in project {} uses continuous auto-upgrades.",
                        flex.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                );
                continue;
            }
            let major = flex
                .mongo_db_version
                .as_deref()
                .and_then(major_minor_version);
            match major {
                Some(ref version) if supported.contains(version) => facts.push(
                    format!("ver-flex-ok-{}-{}", slug(&group.id), slug(&flex.name)),
                    "Supported Flex MongoDB version",
                    format!(
                        "Flex cluster {} in project {} runs supported MongoDB {version}.",
                        flex.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/mongoDBVersions",
                ),
                Some(ref version) if !supported.is_empty() => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&flex.id], &flex.name),
                        format!("ver-flex-eol-{}-{}", slug(&group.id), slug(&flex.name)),
                        "Unsupported Flex MongoDB version",
                        format!(
                            "Flex cluster {} in project {} runs MongoDB {version}, absent from supported versions {:?}.",
                            flex.name, group.name, group.supported_mongodb_versions
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/mongoDBVersions",
                    );
                }
                _ => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("ver-flex-unknown-{}-{}", slug(&group.id), slug(&flex.name)),
                        "Flex MongoDB version missing",
                        format!(
                            "Could not compare MongoDB version for Flex cluster {} in project {}.",
                            flex.name, group.name
                        ),
                        catalog::SOURCE,
                    );
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => {
            format!("All {evaluated} active cluster(s) run a supported MongoDB version.")
        }
        Outcome::Failed => format!(
            "Found {violations} cluster(s) running an unsupported or end-of-life MongoDB version."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ => "MongoDB version support could not be verified across all clusters.".to_owned(),
    };
    ctx.finish(
        catalog::SUPPORTED_MONGODB_VERSION,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 16: `mongodb-atlas-private-connectivity`.
pub(super) fn eval_private_connectivity(ctx: &EvalCtx<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        catalog::PRIVATE_CONNECTIVITY_V1
    } else {
        catalog::PRIVATE_CONNECTIVITY
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let require_private_only = ctx.params.require_private_only == Some(true);
    let mut violations = 0usize;
    let mut dedicated_projects = 0usize;

    for group in &ctx.inputs.groups {
        let unknown_tier_count = group
            .clusters
            .iter()
            .filter(|cluster| cluster.is_unknown_tier())
            .count();
        if unknown_tier_count > 0 {
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_gap(
                format!("tier-unknown-{}", slug(&group.id)),
                "Cluster tier unknown",
                format!(
                    "Project {} ({}) has {unknown_tier_count} cluster(s) with an omitted or unrecognized tier.",
                    group.name, group.id
                ),
                "GET /api/atlas/v2/groups/{groupId}/clusters",
            );
        }
        let dedicated_count = group
            .clusters
            .iter()
            .filter(|cluster| cluster.is_dedicated())
            .count();
        if dedicated_count == 0 {
            if unknown_tier_count == 0 && group.clusters_error.is_none() {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-no-dedicated-{}", slug(&group.id)),
                    "No M10+ dedicated clusters in project",
                    format!(
                        "Project {} ({}) hosts only Free/Flex clusters (or no clusters); Private Endpoints and VPC Peering require M10+ dedicated clusters.",
                        group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
            }
            continue;
        }
        dedicated_projects = dedicated_projects.saturating_add(1);

        let mut group_read_error = false;
        if let Some(error) = group.private_endpoints_error {
            group_read_error = true;
            coverage = coverage.and(true, coverage_reason(error));
            facts.push_gap(
                format!("gap-pe-{}", slug(&group.id)),
                "Private endpoints unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!(
                        "GET /api/atlas/v2/groups/{}/privateEndpoint/{{cloudProvider}}/endpointService",
                        group.id
                    ),
                ),
                catalog::SOURCE,
            );
        }
        if let Some(error) = group.network_peers_error {
            group_read_error = true;
            coverage = coverage.and(true, coverage_reason(error));
            facts.push_gap(
                format!("gap-peers-{}", slug(&group.id)),
                "Network peering unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/peers", group.id),
                ),
                catalog::SOURCE,
            );
        }

        // Atlas OpenAPI v2 `GCPEndpointService`: `serviceAttachmentNames` are Atlas-provisioned
        // service attachment URLs created before any customer VPC endpoint attaches, whereas
        // `endpointGroupNames` lists the customer's connected Google Cloud network endpoint groups.
        // `@1` preserves the pre-IAN-549 `serviceAttachmentNames` check for offline replay.
        let has_non_blank = |items: &[String]| items.iter().any(|item| !item.trim().is_empty());
        let has_available_pe = if v1 {
            group.private_endpoints.iter().any(|endpoint| {
                endpoint.status.eq_ignore_ascii_case("AVAILABLE")
                    && (!endpoint.interface_endpoints.is_empty()
                        || !endpoint.private_endpoints.is_empty()
                        || !endpoint.service_attachment_names.is_empty())
            })
        } else {
            group.private_endpoints.iter().any(|endpoint| {
                endpoint.status.eq_ignore_ascii_case("AVAILABLE")
                    && (has_non_blank(&endpoint.interface_endpoints)
                        || has_non_blank(&endpoint.private_endpoints)
                        || has_non_blank(&endpoint.endpoint_group_names))
            })
        };
        let has_available_peer = group.network_peers.iter().any(|peer| {
            peer.status_name
                .as_deref()
                .is_some_and(|status| status.eq_ignore_ascii_case("AVAILABLE"))
                || peer
                    .status
                    .as_deref()
                    .is_some_and(|status| status.eq_ignore_ascii_case("AVAILABLE"))
        });

        for endpoint in &group.private_endpoints {
            if endpoint.cloud_provider.eq_ignore_ascii_case("GCP")
                && endpoint.port_mapping_enabled == Some(false)
            {
                facts.push(
                    format!("gcp-port-map-{}-{}", slug(&group.id), slug(&endpoint.id)),
                    "GCP Private Service Connect without port mapping",
                    format!(
                        "GCP Private Endpoint Service {} in project {} has portMappingEnabled=false (deprecated April 30, 2027).",
                        endpoint.id, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/privateEndpoint/GCP/endpointService",
                );
            }
        }

        if !group_read_error && !has_available_pe && !has_available_peer {
            violations = violations.saturating_add(1);
            let detail = if v1 {
                format!(
                    "Project {} ({}) hosts {dedicated_count} dedicated cluster(s) with zero AVAILABLE Private Endpoint Services and zero AVAILABLE Network Peering connections.",
                    group.name, group.id
                )
            } else {
                format!(
                    "Project {} ({}) hosts {dedicated_count} dedicated cluster(s) with zero AVAILABLE Private Endpoint Services with attached customer endpoints (interfaceEndpoints, privateEndpoints, or GCP endpointGroupNames) and zero AVAILABLE Network Peering connections.",
                    group.name, group.id
                )
            };
            facts.push_failure(
                resource("project", &[&group.id], &group.name),
                format!("no-private-net-{}", slug(&group.id)),
                "Project lacks private connectivity",
                detail,
                catalog::SOURCE,
            );
        } else if has_available_pe || has_available_peer {
            facts.push(
                format!("private-net-ok-{}", slug(&group.id)),
                "Private connectivity configured",
                format!(
                    "Project {} ({}) has private connectivity (privateEndpoint={has_available_pe}, peering={has_available_peer}).",
                    group.name, group.id
                ),
                catalog::SOURCE,
            );
        }

        if require_private_only {
            if let Some(error) = group.ip_access_list_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-al-{}", slug(&group.id)),
                    "Project IP access list unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!("GET /api/atlas/v2/groups/{}/accessList", group.id),
                    ),
                    catalog::SOURCE,
                );
            } else if !group.ip_access_list.is_empty() {
                violations = violations.saturating_add(1);
                let mut entries = group
                    .ip_access_list
                    .iter()
                    .map(|entry| entry.resource("ip-access-list", &group.id));
                facts.push_failure(
                    entries.next().flatten(),
                    format!("public-al-present-{}", slug(&group.id)),
                    "Public IP access list entries present under requirePrivateOnly",
                    format!(
                        "Project {} ({}) has {} IP access list entry/entries while requirePrivateOnly is true.",
                        group.name,
                        group.id,
                        group.ip_access_list.len()
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/accessList",
                );
                for entry in entries {
                    facts.record_resource(entry);
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if dedicated_projects == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {dedicated_projects} project(s) with dedicated clusters use AVAILABLE Private Endpoints or Network Peering."
        ),
        Outcome::Failed => format!(
            "Private connectivity check found {violations} violation(s) across {dedicated_projects} project(s)."
        ),
        _ => "Private connectivity could not be verified (Free/Flex-only projects or unreadable network data).".to_owned(),
    };
    ctx.finish(rule, scope, None, coverage, outcome, facts, description)
}

/// Rule 17: `mongodb-atlas-cmk-encryption-at-rest`.
pub(super) fn eval_cmk_encryption_at_rest(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let require_search_cmk = ctx.params.require_search_node_cmk == Some(true);
    let mut violations = 0usize;
    let mut evaluated = 0usize;

    for group in &ctx.inputs.groups {
        for flex in &group.flex_clusters {
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_gap(
                format!("tier-flex-{}-{}", slug(&group.id), slug(&flex.name)),
                "Flex cluster does not support CMK",
                format!(
                    "Flex cluster {} in project {} does not support Customer Key Management (default AES-256 volume encryption still applies).",
                    flex.name, group.name
                ),
                "GET /api/atlas/v2/groups/{groupId}/flexClusters",
            );
        }

        for cluster in group
            .clusters
            .iter()
            .filter(|cluster| !cluster.paused && cluster.is_unknown_tier())
        {
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_gap(
                format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                "Cluster tier unknown",
                format!(
                    "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                    cluster.name, group.name, cluster.tier
                ),
                "GET /api/atlas/v2/groups/{groupId}/clusters",
            );
        }

        let dedicated_active: Vec<_> = group
            .clusters
            .iter()
            .filter(|cluster| !cluster.paused && cluster.is_dedicated())
            .collect();

        for cluster in group
            .clusters
            .iter()
            .filter(|cluster| cluster.is_free_or_shared())
        {
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_gap(
                format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                "Free/shared cluster does not support CMK",
                format!(
                    "Cluster {} ({}) in project {} does not support CMK (requires M10+ dedicated).",
                    cluster.name, cluster.tier, group.name
                ),
                "GET /api/atlas/v2/groups/{groupId}/clusters",
            );
        }

        if dedicated_active.is_empty() {
            continue;
        }

        if let Some(error) = group.encryption_at_rest_error {
            coverage = coverage.and(true, coverage_reason(error));
            facts.push_gap(
                format!("gap-ear-{}", slug(&group.id)),
                "Encryption at Rest configuration unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/encryptionAtRest", group.id),
                ),
                catalog::SOURCE,
            );
            continue;
        }

        // Atlas OpenAPI v2 `EncryptionAtRest`
        // (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>): missing `ear`,
        // omitted `encryptionAtRestProvider`, omitted KMS `enabled`/`valid`, or omitted
        // `enabledForSearchNodes` (when required) emit `NotStated` rather than passing or
        // failing without evidence.
        let Some(ear) = group.encryption_at_rest.as_ref() else {
            coverage = coverage.and(true, CoverageReason::NotStated);
            facts.push_gap(
                format!("missing-ear-{}", slug(&group.id)),
                "Encryption at Rest configuration missing",
                format!(
                    "Project {} ({}) did not return an Encryption at Rest configuration.",
                    group.name, group.id
                ),
                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
            );
            continue;
        };

        for cluster in dedicated_active {
            evaluated = evaluated.saturating_add(1);
            let provider = cluster
                .encryption_at_rest_provider
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_ascii_uppercase);
            let Some(provider) = provider else {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("cmk-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster encryptionAtRestProvider omitted",
                    format!(
                        "Cluster {} in project {} omitted encryptionAtRestProvider.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            };
            if provider == "NONE" {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("cluster", &[&cluster.id], &cluster.name),
                    format!("cmk-fail-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "CMK encryption disabled",
                    format!(
                        "Cluster {} in project {} has encryptionAtRestProvider=NONE.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            let kms_state = match provider.as_str() {
                "AWS" => ear.aws_kms.as_ref().map(|kms| (kms.enabled, kms.valid)),
                "AZURE" => ear
                    .azure_key_vault
                    .as_ref()
                    .map(|kms| (kms.enabled, kms.valid)),
                "GCP" => ear
                    .google_cloud_kms
                    .as_ref()
                    .map(|kms| (kms.enabled, kms.valid)),
                _ => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("cmk-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Unrecognized encryptionAtRestProvider",
                        format!(
                            "Cluster {} in project {} reported unrecognized encryptionAtRestProvider='{provider}'.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                    continue;
                }
            };
            match kms_state {
                Some((Some(true), Some(true))) => {
                    facts.push(
                        format!("cmk-ok-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "CMK encryption active",
                        format!(
                            "Cluster {} in project {} uses valid {provider} Customer Key Management.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
                Some((Some(false), _)) | Some((_, Some(false))) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("cmk-fail-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "CMK encryption disabled or invalid",
                        format!(
                            "Cluster {} in project {} references {provider} KMS whose enabled/valid state is {:?}.",
                            cluster.name, group.name, kms_state
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
                _ => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("cmk-undecided-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "CMK KMS status omitted",
                        format!(
                            "Cluster {} in project {} references {provider} KMS, but project encryptionAtRest omitted enabled/valid status.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
            }
        }

        if require_search_cmk {
            match ear.enabled_for_search_nodes {
                Some(true) => facts.push(
                    format!("cmk-search-ok-{}", slug(&group.id)),
                    "Search node CMK enabled",
                    format!(
                        "Project {} ({}) has enabledForSearchNodes=true.",
                        group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                ),
                Some(false) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("project", &[&group.id], &group.name),
                        format!("cmk-search-{}", slug(&group.id)),
                        "Search node CMK disabled",
                        format!(
                            "Project {} ({}) has enabledForSearchNodes=false while requireSearchNodeCmk is true.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("cmk-search-missing-{}", slug(&group.id)),
                        "Search node CMK flag omitted",
                        format!(
                            "Project {} ({}) omitted enabledForSearchNodes while requireSearchNodeCmk is true.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {evaluated} dedicated M10+ cluster(s) enable valid Customer Key Management encryption at rest."
        ),
        Outcome::Failed => format!(
            "CMK encryption at rest check found {violations} violation(s) across {evaluated} dedicated cluster(s)."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ => "CMK encryption at rest could not be verified across all clusters (Free/Flex tier gate, paused, omitted field, or read error).".to_owned(),
    };
    ctx.finish(
        catalog::CMK_ENCRYPTION_AT_REST,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 18: `mongodb-atlas-backup-pitr-and-retention`.
pub(super) fn eval_backup_pitr_and_retention(ctx: &EvalCtx<'_>, v1: bool) -> CheckResult {
    let rule = if v1 {
        catalog::BACKUP_PITR_AND_RETENTION_V1
    } else {
        catalog::BACKUP_PITR_AND_RETENTION
    };
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let (Some(min_restore_days), Some(min_retention_days)) = (
        ctx.params.min_restore_window_days,
        ctx.params.min_snapshot_retention_days,
    ) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if ctx.params.min_restore_window_days.is_none() {
            blocking_settings.push("Minimum restore window");
        }
        if ctx.params.min_snapshot_retention_days.is_none() {
            blocking_settings.push("Minimum snapshot retention");
        }
        facts.push_gap(
            "missing-pitr-params",
            "Backup PITR/retention targets unset",
            "Set both minRestoreWindowDays and minSnapshotRetentionDays to evaluate PITR and backup retention.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            rule,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Backup PITR and retention check waits for minRestoreWindowDays and minSnapshotRetentionDays.".to_owned(),
            &blocking_settings,
        );
    };

    let require_cross_region = ctx.params.require_cross_region_copy == Some(true);
    let mut violations = 0usize;
    let mut evaluated = 0usize;

    for group in &ctx.inputs.groups {
        for flex in &group.flex_clusters {
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_gap(
                format!("tier-flex-{}-{}", slug(&group.id), slug(&flex.name)),
                "Flex cluster lacks PITR/custom backup schedules",
                format!(
                    "Flex cluster {} in project {} does not support Continuous Cloud Backups (PITR) or custom backup schedules.",
                    flex.name, group.name
                ),
                "GET /api/atlas/v2/groups/{groupId}/flexClusters",
            );
        }

        for cluster in &group.clusters {
            if cluster.is_free_or_shared() {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Free/shared cluster lacks PITR",
                    format!(
                        "Cluster {} ({}) in project {} does not support Continuous Cloud Backups (PITR).",
                        cluster.name, cluster.tier, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.is_unknown_tier() {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster tier unknown",
                    format!(
                        "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                        cluster.name, group.name, cluster.tier
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.paused {
                continue;
            }

            evaluated = evaluated.saturating_add(1);
            if !v1 && cluster.is_infinite() {
                // Atlas OpenAPI v2 `ClusterDescription20240805.backupEnabled` & `pitEnabled`:
                // Atlas Infinite continuous PITR always runs with an included 24-hour (1-day)
                // window; `backupEnabled = false` disables Additional Backup Retention only.
                let pit_disabled = cluster.pit_enabled == Some(false);
                if pit_disabled {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("pitr-off-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Continuous Cloud Backups (PITR) disabled",
                        format!(
                            "Atlas Infinite cluster {} in project {} reported pitEnabled = false.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }

                if let Some(error) = cluster.backup_schedule_error {
                    coverage = coverage.and(true, coverage_reason(error));
                    facts.push_gap(
                        format!("gap-schedule-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Backup schedule unreadable",
                        error_detail(
                            error,
                            catalog::GROUP_READ_ONLY,
                            &format!(
                                "GET /api/atlas/v2/groups/{}/clusters/{}/backup/schedule",
                                group.id, cluster.name
                            ),
                        ),
                        catalog::SOURCE,
                    );
                } else if let Some(schedule) = &cluster.backup_schedule {
                    match schedule.restore_window_days {
                        Some(restore_window) if restore_window < min_restore_days => {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!("restore-win-{}-{}", slug(&group.id), slug(&cluster.name)),
                                "PITR restore window below target",
                                format!(
                                    "Atlas Infinite cluster {} in project {} has restoreWindowDays={restore_window} (< {min_restore_days}).",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                            );
                        }
                        Some(_) => {}
                        None if cluster.backup_enabled == Some(false) => {
                            if !pit_disabled
                                && ATLAS_INFINITE_INCLUDED_WINDOW_DAYS < min_restore_days
                            {
                                violations = violations.saturating_add(1);
                                facts.push_failure(
                                    resource("cluster", &[&cluster.id], &cluster.name),
                                    format!(
                                        "restore-win-{}-{}",
                                        slug(&group.id),
                                        slug(&cluster.name)
                                    ),
                                    "PITR restore window below target",
                                    format!(
                                        "Atlas Infinite cluster {} in project {} has backupEnabled = false (Additional Backup Retention disabled), providing only the included 24-hour ({ATLAS_INFINITE_INCLUDED_WINDOW_DAYS}d) continuous PITR window (< {min_restore_days}d target).",
                                        cluster.name, group.name
                                    ),
                                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                                );
                            }
                        }
                        None => {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "restore-win-missing-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Backup schedule restoreWindowDays omitted",
                                format!(
                                    "Atlas Infinite cluster {} in project {} omitted restoreWindowDays from its backup schedule.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                            );
                        }
                    }

                    let mut max_retention: u64 = 0;
                    let mut has_unknown_unit = false;
                    for item in schedule
                        .policies
                        .iter()
                        .flat_map(|policy| policy.policy_items.iter())
                    {
                        match retention_days(item) {
                            Some(days) => max_retention = max_retention.max(days),
                            None => has_unknown_unit = true,
                        }
                    }
                    let effective_retention = if cluster.backup_enabled == Some(false)
                        && !pit_disabled
                        && !has_unknown_unit
                    {
                        max_retention.max(u64::from(ATLAS_INFINITE_INCLUDED_WINDOW_DAYS))
                    } else {
                        max_retention
                    };
                    if effective_retention < u64::from(min_retention_days) {
                        if has_unknown_unit {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "retention-unit-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Unrecognized backup retention unit",
                                format!(
                                    "Atlas Infinite cluster {} in project {} backup schedule contained an unrecognized retentionUnit.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                            );
                        } else {
                            violations = violations.saturating_add(1);
                            let detail = if cluster.backup_enabled == Some(false) && !pit_disabled {
                                format!(
                                    "Atlas Infinite cluster {} in project {} has backupEnabled = false (Additional Backup Retention disabled), providing only {effective_retention}d of retention (< {min_retention_days}d target). Enable Additional Backup Retention to extend snapshot retention.",
                                    cluster.name, group.name
                                )
                            } else {
                                format!(
                                    "Atlas Infinite cluster {} in project {} max scheduled retention is {effective_retention}d (< {min_retention_days}d).",
                                    cluster.name, group.name
                                )
                            };
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!("retention-{}-{}", slug(&group.id), slug(&cluster.name)),
                                "Snapshot retention below target",
                                detail,
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                            );
                        }
                    }
                } else if cluster.backup_enabled == Some(false) {
                    if !pit_disabled {
                        let included = ATLAS_INFINITE_INCLUDED_WINDOW_DAYS;
                        if included < min_restore_days {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!("restore-win-{}-{}", slug(&group.id), slug(&cluster.name)),
                                "PITR restore window below target",
                                format!(
                                    "Atlas Infinite cluster {} in project {} has backupEnabled = false (Additional Backup Retention disabled), providing only the included 24-hour ({included}d) continuous PITR window (< {min_restore_days}d target). Enable Additional Backup Retention to extend restoreWindowDays.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters",
                            );
                        }
                        if included < min_retention_days {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!("retention-{}-{}", slug(&group.id), slug(&cluster.name)),
                                "Snapshot retention below target",
                                format!(
                                    "Atlas Infinite cluster {} in project {} has backupEnabled = false (Additional Backup Retention disabled), providing only the included 24-hour ({included}d) Atlas-managed retention window (< {min_retention_days}d target). Enable Additional Backup Retention to extend snapshot retention.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters",
                            );
                        }
                        if included >= min_restore_days && included >= min_retention_days {
                            facts.push(
                                format!(
                                    "infinite-pitr-included-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Atlas Infinite included 24-hour PITR window meets target",
                                format!(
                                    "Atlas Infinite cluster {} in project {} runs always-on continuous PITR with the included 24-hour ({included}d) window (backupEnabled = false disables Additional Backup Retention only), meeting restoreWindowDays ({min_restore_days}d) and retention ({min_retention_days}d) targets.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters",
                            );
                        }
                    }
                } else {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!(
                            "missing-schedule-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Backup schedule missing",
                        format!(
                            "Atlas Infinite cluster {} in project {} did not return a backup schedule.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                    );
                }

                if require_cross_region {
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    facts.push_gap(
                        format!(
                            "infinite-copy-region-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Cross-region snapshot copy unsupported on Atlas Infinite",
                        format!(
                            "Atlas Infinite cluster {} in project {} does not support copying snapshots to additional regions during public preview.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }
                continue;
            }

            match cluster.backup_enabled {
                Some(true) => {}
                Some(false) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("pitr-no-backup-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Cloud Backups disabled",
                        format!(
                            "Dedicated cluster {} in project {} has backupEnabled = false.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                    continue;
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!(
                            "pitr-backup-missing-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "Cluster backupEnabled omitted",
                        format!(
                            "Dedicated cluster {} in project {} omitted backupEnabled.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                    continue;
                }
            }
            if !v1 || !cluster.is_infinite() {
                match cluster.pit_enabled {
                    Some(true) => {}
                    Some(false) => {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("cluster", &[&cluster.id], &cluster.name),
                            format!("pitr-off-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Continuous Cloud Backups (PITR) disabled",
                            format!(
                                "Dedicated cluster {} in project {} has pitEnabled = false.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters",
                        );
                    }
                    None => {
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        facts.push_gap(
                            format!("pitr-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Cluster pitEnabled omitted",
                            format!(
                                "Dedicated cluster {} in project {} omitted pitEnabled.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters",
                        );
                    }
                }
            }
            if let Some(error) = cluster.backup_schedule_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-schedule-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Backup schedule unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/clusters/{}/backup/schedule",
                            group.id, cluster.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }
            let Some(schedule) = &cluster.backup_schedule else {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!(
                        "missing-schedule-{}-{}",
                        slug(&group.id),
                        slug(&cluster.name)
                    ),
                    "Backup schedule missing",
                    format!(
                        "Cluster {} in project {} did not return a backup schedule.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                );
                continue;
            };

            match schedule.restore_window_days {
                Some(restore_window) if restore_window < min_restore_days => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("restore-win-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "PITR restore window below target",
                        format!(
                            "Cluster {} in project {} has restoreWindowDays={restore_window} (< {min_restore_days}).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                    );
                }
                Some(_) => {}
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("restore-win-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Backup schedule restoreWindowDays omitted",
                        format!(
                            "Cluster {} in project {} omitted restoreWindowDays from its backup schedule.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                    );
                }
            }

            let mut max_retention: u64 = 0;
            let mut has_unknown_unit = false;
            for item in schedule
                .policies
                .iter()
                .flat_map(|policy| policy.policy_items.iter())
            {
                match retention_days(item) {
                    Some(days) => max_retention = max_retention.max(days),
                    None => has_unknown_unit = true,
                }
            }
            if max_retention < u64::from(min_retention_days) {
                if has_unknown_unit {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("retention-unit-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Unrecognized backup retention unit",
                        format!(
                            "Cluster {} in project {} backup schedule contained an unrecognized retentionUnit.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                    );
                } else {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("retention-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Snapshot retention below target",
                        format!(
                            "Cluster {} in project {} max scheduled retention is {max_retention}d (< {min_retention_days}d).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                    );
                }
            }

            if require_cross_region {
                if v1 {
                    if schedule.copy_settings.is_empty() {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("cluster", &[&cluster.id], &cluster.name),
                            format!("copy-region-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Missing cross-region snapshot copy",
                            format!(
                                "Cluster {} in project {} has no copySettings entries while requireCrossRegionCopy is true.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                        );
                    }
                } else {
                    let is_geosharded = cluster
                        .cluster_type
                        .trim()
                        .eq_ignore_ascii_case("GEOSHARDED");
                    let primary_regions: BTreeSet<String> = cluster
                        .primary_region_names
                        .iter()
                        .map(|region| region.trim().to_ascii_uppercase())
                        .filter(|region| !region.is_empty())
                        .collect();
                    if primary_regions.is_empty() {
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        facts.push_gap(
                            format!(
                                "copy-region-unknown-{}-{}",
                                slug(&group.id),
                                slug(&cluster.name)
                            ),
                            "Cluster primary regions unavailable for cross-region copy check",
                            format!(
                                "Cluster {} in project {} omitted or left ambiguous primary electable regionConfigs metadata (regionName/priority); cannot verify off-primary copySettings targets.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters",
                        );
                    } else {
                        let raw_zones: Vec<(Option<String>, BTreeSet<String>)> =
                            if !cluster.replication_zones.is_empty() {
                                cluster
                                    .replication_zones
                                    .iter()
                                    .map(|zone| {
                                        let zone_id = zone
                                            .zone_id
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|id| !id.is_empty())
                                            .map(ToOwned::to_owned);
                                        let primaries = zone
                                            .primary_region_names
                                            .iter()
                                            .map(|region| region.trim().to_ascii_uppercase())
                                            .filter(|region| !region.is_empty())
                                            .collect();
                                        (zone_id, primaries)
                                    })
                                    .collect()
                            } else if !is_geosharded && primary_regions.len() == 1 {
                                vec![(None, primary_regions.clone())]
                            } else {
                                Vec::new()
                            };

                        let require_zone_ids = is_geosharded || raw_zones.len() > 1;
                        if raw_zones.is_empty()
                            || raw_zones.iter().any(|(_, primaries)| primaries.is_empty())
                        {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "copy-region-zone-missing-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "Cluster zone primary metadata unavailable for cross-region copy check",
                                format!(
                                    "Cluster {} in project {} is missing zone-level primary region metadata; cannot verify per-zone copySettings targets.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters",
                            );
                        } else if require_zone_ids {
                            let missing_spec_zone_id =
                                raw_zones.iter().any(|(zone_id, _)| zone_id.is_none());
                            let missing_copy_zone_id = schedule.copy_settings.iter().any(|copy| {
                                copy.zone_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|id| !id.is_empty())
                                    .is_none()
                            });
                            if missing_spec_zone_id || missing_copy_zone_id {
                                coverage = coverage.and(true, CoverageReason::NotStated);
                                facts.push_gap(
                                    format!(
                                        "copy-region-zone-id-missing-{}-{}",
                                        slug(&group.id),
                                        slug(&cluster.name)
                                    ),
                                    "Zone linkage metadata missing for multi-zone cross-region copy check",
                                    format!(
                                        "Cluster {} in project {} omitted zoneId on replicationSpecs or copySettings; cannot match cross-region snapshot copies to their source zones.",
                                        cluster.name, group.name
                                    ),
                                    "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
                                );
                            } else {
                                let mut zones_by_id: BTreeMap<String, BTreeSet<String>> =
                                    BTreeMap::new();
                                for (zone_id, primaries) in raw_zones {
                                    if let Some(zone_id) = zone_id {
                                        zones_by_id.entry(zone_id).or_default().extend(primaries);
                                    }
                                }
                                for (zone_id, zone_primaries) in &zones_by_id {
                                    let zone_copies: Vec<&BackupCopySetting> = schedule
                                        .copy_settings
                                        .iter()
                                        .filter(|copy| {
                                            copy.zone_id.as_deref().map(str::trim).is_some_and(
                                                |copy_zone| copy_zone == zone_id.as_str(),
                                            )
                                        })
                                        .collect();
                                    match evaluate_zone_cross_region_copy(
                                        group,
                                        cluster,
                                        Some(zone_id.as_str()),
                                        zone_primaries,
                                        &zone_copies,
                                        &mut facts,
                                    ) {
                                        ZoneCopyOutcome::Passed => {}
                                        ZoneCopyOutcome::Failed => {
                                            violations = violations.saturating_add(1);
                                        }
                                        ZoneCopyOutcome::SourceUnavailable => {
                                            coverage =
                                                coverage.and(true, CoverageReason::NotStated);
                                        }
                                    }
                                }
                            }
                        } else if let Some((sole_zone_id, sole_primaries)) = raw_zones.first() {
                            let zone_copies: Vec<&BackupCopySetting> = schedule
                                .copy_settings
                                .iter()
                                .filter(|copy| {
                                    let copy_zone = copy
                                        .zone_id
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|id| !id.is_empty());
                                    match (sole_zone_id.as_deref(), copy_zone) {
                                        (Some(expected), Some(actual)) => expected == actual,
                                        _ => true,
                                    }
                                })
                                .collect();
                            match evaluate_zone_cross_region_copy(
                                group,
                                cluster,
                                None,
                                sole_primaries,
                                &zone_copies,
                                &mut facts,
                            ) {
                                ZoneCopyOutcome::Passed => {}
                                ZoneCopyOutcome::Failed => {
                                    violations = violations.saturating_add(1);
                                }
                                ZoneCopyOutcome::SourceUnavailable => {
                                    coverage = coverage.and(true, CoverageReason::NotStated);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {evaluated} dedicated M10+ cluster(s) enable PITR and meet restore window ({min_restore_days}d) and retention ({min_retention_days}d) targets."
        ),
        Outcome::Failed => format!(
            "Backup PITR and retention check found {violations} violation(s) across {evaluated} dedicated cluster(s)."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ if v1 => "Backup PITR and retention could not be verified for all clusters (Free/Flex tier gate, paused, omitted field, or read error).".to_owned(),
        _ => "Backup PITR and retention could not be verified for all clusters (Free/Flex tier gate, Atlas Infinite cross-region preview limitation, paused, omitted field, or read error).".to_owned(),
    };
    ctx.finish(rule, scope, None, coverage, outcome, facts, description)
}

enum ZoneCopyOutcome {
    Passed,
    Failed,
    SourceUnavailable,
}

fn evaluate_zone_cross_region_copy(
    group: &GroupData,
    cluster: &Cluster,
    zone_id: Option<&str>,
    primary_regions: &BTreeSet<String>,
    zone_copies: &[&BackupCopySetting],
    facts: &mut Facts,
) -> ZoneCopyOutcome {
    let id_suffix = match zone_id {
        Some(zone) => format!("{}-{}-{}", slug(&group.id), slug(&cluster.name), slug(zone)),
        None => format!("{}-{}", slug(&group.id), slug(&cluster.name)),
    };
    let scope_label = match zone_id {
        Some(zone) => format!(
            "Cluster {} zone {zone} in project {}",
            cluster.name, group.name
        ),
        None => format!("Cluster {} in project {}", cluster.name, group.name),
    };
    let off_primary_copies: Vec<&BackupCopySetting> = zone_copies
        .iter()
        .copied()
        .filter(|copy| {
            let target = copy.region_name.trim().to_ascii_uppercase();
            !target.is_empty() && !primary_regions.contains(&target)
        })
        .collect();
    if off_primary_copies.is_empty() {
        let primary_list: Vec<&str> = primary_regions.iter().map(String::as_str).collect();
        facts.push_failure(
            resource("cluster", &[&cluster.id], &cluster.name),
            format!("copy-region-{id_suffix}"),
            "Missing off-primary snapshot copy",
            format!(
                "{scope_label} (primary region(s): {}) has no copySettings entry targeting a different region while requireCrossRegionCopy is true.",
                primary_list.join(", ")
            ),
            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
        );
        ZoneCopyOutcome::Failed
    } else if off_primary_copies
        .iter()
        .any(|copy| copy.should_copy_oplogs == Some(true))
    {
        let targets: Vec<&str> = off_primary_copies
            .iter()
            .filter(|copy| copy.should_copy_oplogs == Some(true))
            .map(|copy| copy.region_name.trim())
            .collect();
        facts.push(
            format!("copy-region-ok-{id_suffix}"),
            "Cross-region snapshot and oplog copy enabled",
            format!(
                "{scope_label} copies snapshots and PITR oplogs from primary region(s) to target(s): {}.",
                targets.join(", ")
            ),
            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
        );
        ZoneCopyOutcome::Passed
    } else if off_primary_copies
        .iter()
        .any(|copy| copy.should_copy_oplogs.is_none())
    {
        facts.push_gap(
            format!("copy-oplogs-missing-{id_suffix}"),
            "Off-primary copySettings omitted shouldCopyOplogs",
            format!(
                "{scope_label} has off-primary copySettings entry/entries with omitted shouldCopyOplogs; cannot verify PITR oplog replication."
            ),
            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
        );
        ZoneCopyOutcome::SourceUnavailable
    } else {
        facts.push_failure(
            resource("cluster", &[&cluster.id], &cluster.name),
            format!("copy-oplogs-off-{id_suffix}"),
            "Off-primary PITR oplog copy disabled",
            format!(
                "{scope_label} has off-primary copySettings entries, but all set shouldCopyOplogs = false while requireCrossRegionCopy is true."
            ),
            "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/schedule",
        );
        ZoneCopyOutcome::Failed
    }
}

fn retention_days(item: &BackupPolicyItem) -> Option<u64> {
    let value = u64::from(item.retention_value);
    match item.retention_unit.trim().to_ascii_lowercase().as_str() {
        "days" => Some(value),
        "weeks" => Some(value.saturating_mul(7)),
        "months" => Some(value.saturating_mul(30)),
        "years" => Some(value.saturating_mul(365)),
        _ => None,
    }
}

/// Rule 19: `mongodb-atlas-resource-policy-compliance`.
pub(super) fn eval_resource_policy_compliance(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = vec![ctx.inputs.target().id];
    let observed_any = (ctx.inputs.resource_policies_error.is_none()
        || !ctx.inputs.resource_policies.is_empty())
        || (ctx.inputs.non_compliant_resources_error.is_none()
            || !ctx.inputs.non_compliant_resources.is_empty());

    if let Some(error) = ctx.inputs.resource_policies_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-resource-policies",
            "Resource policies unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/resourcePolicies",
            ),
            catalog::SOURCE,
        );
    }
    if let Some(error) = ctx.inputs.non_compliant_resources_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-non-compliant",
            "Non-compliant resources unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/nonCompliantResources",
            ),
            catalog::SOURCE,
        );
    }

    for resource in &ctx.inputs.non_compliant_resources {
        let names_note = if resource.violated_policy_names.is_empty() {
            String::new()
        } else {
            format!(" (names: {:?})", resource.violated_policy_names)
        };
        facts.push_failure(
            super::resource(
                "policy-resource",
                &[&resource.resource_type, &resource.resource_id],
                &resource.resource_name,
            ),
            format!("noncompliant-{}", slug(&resource.resource_id)),
            "Non-compliant Atlas resource",
            format!(
                "Resource {} ({}, type {}) violates policy ID(s): {:?}{names_note}.",
                resource.resource_name,
                resource.resource_id,
                resource.resource_type,
                resource.violated_policy_ids
            ),
            "GET /api/atlas/v2/orgs/{orgId}/nonCompliantResources",
        );
    }

    facts.push_pinned(
        "summary",
        "Atlas Resource Policy summary",
        format!(
            "{} active Atlas Resource Policy/Policies configured; {} non-compliant resource(s) reported.",
            ctx.inputs.resource_policies.len(),
            ctx.inputs.non_compliant_resources.len()
        ),
        "GET /api/atlas/v2/orgs/{orgId}/resourcePolicies",
    );

    if !ctx.inputs.non_compliant_resources.is_empty() {
        return ctx.finish(
            catalog::RESOURCE_POLICY_COMPLIANCE,
            scope,
            None,
            coverage,
            Outcome::Failed,
            facts,
            format!(
                "{} resource(s) violate active Atlas Resource Policies.",
                ctx.inputs.non_compliant_resources.len()
            ),
        );
    }

    if coverage.state() != CoverageState::Complete {
        return ctx.finish(
            catalog::RESOURCE_POLICY_COMPLIANCE,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Atlas Resource Policies or non-compliant resources could not be read in full."
                .to_owned(),
        );
    }

    if ctx.inputs.resource_policies.is_empty() {
        facts.push_gap(
            "no-resource-policies",
            "No Atlas Resource Policies configured",
            "Atlas Resource Policies are allow-by-default; with zero active policies Atlas performs no policy compliance evaluation.",
            "GET /api/atlas/v2/orgs/{orgId}/resourcePolicies",
        );
        return ctx.finish(
            catalog::RESOURCE_POLICY_COMPLIANCE,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "No active Atlas Resource Policies are configured in the organization.".to_owned(),
        );
    }

    ctx.finish(
        catalog::RESOURCE_POLICY_COMPLIANCE,
        scope,
        None,
        coverage,
        Outcome::Passed,
        facts,
        format!(
            "{} active Atlas Resource Policy/Policies report zero non-compliant resources.",
            ctx.inputs.resource_policies.len()
        ),
    )
}

/// Rule 20: `mongodb-atlas-security-alerts-configured-and-addressed`.
pub(super) fn eval_security_alerts(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = ctx.inputs.groups.iter().any(|group| {
        group.alert_configs_error.is_none()
            || !group.alert_configs.is_empty()
            || group.open_alerts_error.is_none()
            || !group.open_alerts.is_empty()
    });

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let required_events = ctx
        .params
        .required_alert_event_types
        .as_deref()
        .unwrap_or_default();
    let Some(max_open_days) = ctx.params.max_open_alert_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = vec!["Maximum open alert age"];
        if required_events.is_empty() {
            blocking_settings.push("Required alert event types");
        }
        facts.push_gap(
            "missing-alert-params",
            "Alert parameters unset",
            "Set requiredAlertEventTypes and maxOpenAlertAgeDays to evaluate Atlas security alerts.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Security alerts check waits for requiredAlertEventTypes and maxOpenAlertAgeDays."
                .to_owned(),
            &blocking_settings,
        );
    };
    if required_events.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-required-alert-types",
            "Required alert event types unset",
            "Set at least one entry in requiredAlertEventTypes to evaluate alert configuration coverage.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Security alerts check waits for requiredAlertEventTypes.".to_owned(),
            &["Required alert event types"],
        );
    }

    let required_set: BTreeSet<&str> = required_events.iter().map(String::as_str).collect();
    let now = ctx.inputs.observed_at;
    let max_age_cutoff = now
        .checked_sub_days(Days::new(u64::from(max_open_days)))
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);

    let mut violations = 0usize;
    let mut projects_evaluated = 0usize;

    for group in &ctx.inputs.groups {
        let has_dedicated = group.clusters.iter().any(|cluster| cluster.is_dedicated());
        let has_unknown_tier = group
            .clusters
            .iter()
            .any(|cluster| cluster.is_unknown_tier());
        let mut reported_clusters_error = false;
        if let Some(error) = group.alert_configs_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-alert-configs-{}", slug(&group.id)),
                "Project alert configurations unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/alertConfigs", group.id),
                ),
                catalog::SOURCE,
            );
        } else {
            projects_evaluated = projects_evaluated.saturating_add(1);
            for event_type in required_events {
                if is_dedicated_only_alert(event_type) && !has_dedicated {
                    if let Some(error) = group.clusters_error {
                        coverage = coverage.and(observed_any, coverage_reason(error));
                        if !reported_clusters_error {
                            reported_clusters_error = true;
                            facts.push_gap(
                                format!("gap-clusters-{}", slug(&group.id)),
                                "Project dedicated clusters unreadable",
                                error_detail(
                                    error,
                                    catalog::GROUP_READ_ONLY,
                                    &format!("GET /api/atlas/v2/groups/{}/clusters", group.id),
                                ),
                                catalog::SOURCE,
                            );
                        }
                    } else if has_unknown_tier {
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        facts.push_gap(
                            format!("tier-unknown-alert-{}-{}", slug(&group.id), slug(event_type)),
                            "Cluster tier unknown for M10+-only alert",
                            format!(
                                "Alert {event_type} applies to M10+ dedicated features, but project {} has cluster(s) with an unknown tier.",
                                group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/alertConfigs",
                        );
                    } else {
                        coverage = coverage.and(true, CoverageReason::OutOfLicence);
                        facts.push_gap(
                            format!("tier-alert-{}-{}", slug(&group.id), slug(event_type)),
                            "M10+-only alert skipped on Free/Flex project",
                            format!(
                                "Alert {event_type} applies only to M10+ dedicated features; project {} has no dedicated clusters.",
                                group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/alertConfigs",
                        );
                    }
                    continue;
                }
                let covered = group.alert_configs.iter().any(|config| {
                    config.enabled
                        && !config.notifications.is_empty()
                        && config.event_type_name.eq_ignore_ascii_case(event_type)
                });
                if !covered {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("project", &[&group.id], &group.name),
                        format!("missing-alert-{}-{}", slug(&group.id), slug(event_type)),
                        "Required alert configuration missing or disabled",
                        format!(
                            "Project {} ({}) has no enabled alertConfig with notification channels for {event_type}.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/alertConfigs",
                    );
                }
            }
        }

        if let Some(error) = group.open_alerts_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-alerts-{}", slug(&group.id)),
                "Project open alerts unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/alerts?status=OPEN", group.id),
                ),
                catalog::SOURCE,
            );
        } else {
            for alert in &group.open_alerts {
                let event_upper = alert.event_type_name.trim().to_ascii_uppercase();
                let severe = alert.severity.as_deref().is_some_and(|sev| {
                    sev.eq_ignore_ascii_case("ERROR") || sev.eq_ignore_ascii_case("CRITICAL")
                });
                if !(required_set.contains(event_upper.as_str()) || severe) {
                    continue;
                }
                let acknowledged = alert.acknowledged_until.is_some_and(|until| until > now);
                if !acknowledged && alert.created < max_age_cutoff {
                    violations = violations.saturating_add(1);
                    facts.push_failure_at(
                        resource("alert", &[&alert.id], &alert.id),
                        format!("open-alert-{}-{}", slug(&group.id), slug(&alert.id)),
                        "Unacknowledged open security/critical alert",
                        format!(
                            "OPEN alert {} ({}, severity {:?}) in project {} created at {} exceeds {max_open_days} day(s).",
                            alert.id,
                            alert.event_type_name,
                            alert.severity,
                            group.name,
                            alert.created
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/alerts?status=OPEN",
                        alert.created,
                    );
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if projects_evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {projects_evaluated} project(s) enable required security alerts with active notifications and zero overdue unacknowledged OPEN alerts."
        ),
        Outcome::Failed => format!(
            "Security alerts check found {violations} missing alert configuration(s) or overdue OPEN alert(s)."
        ),
        _ => "Security alerts could not be fully verified across all projects.".to_owned(),
    };
    ctx.finish(
        catalog::SECURITY_ALERTS_CONFIGURED_AND_ADDRESSED,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

fn is_dedicated_only_alert(event_type: &str) -> bool {
    let upper = event_type.trim().to_ascii_uppercase();
    upper.ends_with("_ENCRYPTION_KEY_INVALID")
        || upper.ends_with("_ENCRYPTION_KEY_NEEDS_ROTATION")
        || upper == "CPS_SNAPSHOT_BEHIND"
        || upper == "PUSH_BASED_LOG_EXPORT_STOPPED"
}

/// Rule 21: `mongodb-atlas-cluster-termination-protection`.
pub(super) fn eval_cluster_termination_protection(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let selectors = ctx
        .params
        .in_scope_projects_or_tags
        .as_deref()
        .unwrap_or_default();
    if selectors.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        facts.push_gap(
            "missing-scope-selectors",
            "In-scope production projects/tags unset",
            "Set inScopeProjectsOrTags to identify production clusters requiring Termination Protection.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::CLUSTER_TERMINATION_PROTECTION,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Cluster Termination Protection check waits for inScopeProjectsOrTags.".to_owned(),
            &["In-scope projects or tags"],
        );
    }

    let selector_set: BTreeSet<&str> = selectors.iter().map(String::as_str).collect();
    let mut violations = 0usize;
    let mut matched = 0usize;

    // Atlas OpenAPI v2 `ClusterDescription20240805.terminationProtectionEnabled` and
    // `FlexClusterDescription20241113.terminationProtectionEnabled` both declare `"default": false`:
    // <https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>.
    for group in &ctx.inputs.groups {
        let project_matches = selector_set.contains(group.id.to_ascii_lowercase().as_str())
            || selector_set.contains(group.name.to_ascii_lowercase().as_str());

        for cluster in &group.clusters {
            if cluster.paused {
                continue;
            }
            if !project_matches && !tags_match(&cluster.tags, &selector_set) {
                continue;
            }
            matched = matched.saturating_add(1);
            if cluster.termination_protection_enabled != Some(true) {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("cluster", &[&cluster.id], &cluster.name),
                    format!("term-off-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Termination Protection disabled",
                    format!(
                        "In-scope cluster {} in project {} has terminationProtectionEnabled = {:?}.",
                        cluster.name, group.name, cluster.termination_protection_enabled
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
            } else {
                facts.push(
                    format!("term-on-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Termination Protection enabled",
                    format!(
                        "In-scope cluster {} in project {} has terminationProtectionEnabled = true.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
            }
        }

        for flex in &group.flex_clusters {
            if !project_matches && !tags_match(&flex.tags, &selector_set) {
                continue;
            }
            matched = matched.saturating_add(1);
            if flex.termination_protection_enabled != Some(true) {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("cluster", &[&flex.id], &flex.name),
                    format!("term-flex-off-{}-{}", slug(&group.id), slug(&flex.name)),
                    "Flex Termination Protection disabled",
                    format!(
                        "In-scope Flex cluster {} in project {} has terminationProtectionEnabled = {:?}.",
                        flex.name, group.name, flex.termination_protection_enabled
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                );
            } else {
                facts.push(
                    format!("term-flex-on-{}-{}", slug(&group.id), slug(&flex.name)),
                    "Flex Termination Protection enabled",
                    format!(
                        "In-scope Flex cluster {} in project {} has terminationProtectionEnabled = true.",
                        flex.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/flexClusters",
                );
            }
        }
    }

    if matched == 0 && violations == 0 {
        facts.push_gap(
            "no-matched-clusters",
            "No clusters matched inScopeProjectsOrTags",
            format!(
                "Zero non-paused clusters matched inScopeProjectsOrTags ({:?}).",
                selectors
            ),
            catalog::SOURCE,
        );
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if matched == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {matched} in-scope production cluster(s) enable Termination Protection."
        ),
        Outcome::Failed => format!(
            "{violations} of {matched} in-scope cluster(s) have Termination Protection disabled."
        ),
        _ => "Termination Protection could not be judged (no clusters matched or listings incomplete).".to_owned(),
    };
    ctx.finish(
        catalog::CLUSTER_TERMINATION_PROTECTION,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

fn tags_match(tags: &BTreeMap<String, String>, selectors: &BTreeSet<&str>) -> bool {
    tags.iter().any(|(key, value)| {
        let pair = format!(
            "{}={}",
            key.trim().to_ascii_lowercase(),
            value.trim().to_ascii_lowercase()
        );
        selectors.contains(pair.as_str())
    })
}

/// Rule 22: `mongodb-atlas-backup-restore-tested`.
/// Reads Flex restore jobs under `ORG_READ_ONLY` / `GROUP_READ_ONLY`; on M10+ dedicated clusters
/// HTTP 403 yields `InsufficientEvidence` with `CoverageReason::MissingPermission` naming
/// `Project Backup Manager` without requesting write roles.
pub(super) fn eval_backup_restore_tested(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let (Some(max_age_days), Some(scope_level)) =
        (ctx.params.max_restore_test_age_days, ctx.params.scope_level)
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if ctx.params.max_restore_test_age_days.is_none() {
            blocking_settings.push("Maximum restore test age");
        }
        if ctx.params.scope_level.is_none() {
            blocking_settings.push("Restore test scope level");
        }
        facts.push_gap(
            "missing-restore-params",
            "Restore test parameters unset",
            "Set both maxRestoreTestAgeDays and scopeLevel ('cluster' or 'project') to judge backup restore tests.",
            "Open Compliance parameters",
        );
        return ctx.finish_with_blocking_settings(
            catalog::BACKUP_RESTORE_TESTED,
            scope,
            None,
            coverage,
            Outcome::InsufficientEvidence,
            facts,
            "Backup restore test check waits for maxRestoreTestAgeDays and scopeLevel.".to_owned(),
            &blocking_settings,
        );
    };

    let now = ctx.inputs.observed_at;
    let cutoff = now
        .checked_sub_days(Days::new(u64::from(max_age_days)))
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);

    let mut violations = 0usize;
    let mut readable_units = 0usize;

    for group in &ctx.inputs.groups {
        let mut project_has_eligible = false;
        let mut project_fully_readable = true;
        let mut project_has_completed = false;

        for cluster in &group.clusters {
            if cluster.is_free_or_shared() {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Free/shared cluster without backup restores",
                    format!(
                        "Free/shared cluster {} ({}) in project {} does not support Cloud Backup restore jobs.",
                        cluster.name, cluster.tier, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.is_unknown_tier() {
                project_fully_readable = false;
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster tier unknown",
                    format!(
                        "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                        cluster.name, group.name, cluster.tier
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.paused {
                continue;
            }
            project_has_eligible = true;
            if let Some(error) = cluster.restore_jobs_error {
                project_fully_readable = false;
                coverage = coverage.and(true, coverage_reason(error));
                let detail = if error == SourceError::PermissionDenied {
                    format!(
                        "Reading M10+ restore jobs for cluster {} in project {} requires {} ({}); strictly read-only ORG_READ_ONLY connections do not hold this write-capable role—upload manual DR restore test evidence instead.",
                        cluster.name,
                        group.name,
                        catalog::GROUP_BACKUP_MANAGER_LABEL,
                        catalog::GROUP_BACKUP_MANAGER
                    )
                } else {
                    error_detail(
                        error,
                        catalog::GROUP_BACKUP_MANAGER_LABEL,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/clusters/{}/backup/restoreJobs",
                            group.id, cluster.name
                        ),
                    )
                };
                facts.push_gap(
                    format!("gap-restore-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Dedicated restore jobs require Project Backup Manager",
                    detail,
                    "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/restoreJobs",
                );
                continue;
            }

            let ok = has_completed_dedicated_restore(&cluster.restore_jobs, cutoff, now);
            if ok {
                project_has_completed = true;
            }
            if scope_level == RestoreScopeLevel::Cluster {
                readable_units = readable_units.saturating_add(1);
                if !ok {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!(
                            "no-restore-test-{}-{}",
                            slug(&group.id),
                            slug(&cluster.name)
                        ),
                        "No recent completed restore job",
                        format!(
                            "Dedicated cluster {} in project {} has zero completed restore jobs within {max_age_days} day(s).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/restoreJobs",
                    );
                } else {
                    facts.push(
                        format!("restore-ok-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Recent completed restore job",
                        format!(
                            "Dedicated cluster {} in project {} completed a restore job within {max_age_days} day(s).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/backup/restoreJobs",
                    );
                }
            }
        }

        for flex in &group.flex_clusters {
            project_has_eligible = true;
            if let Some(error) = flex.restore_jobs_error {
                project_fully_readable = false;
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-flex-restore-{}-{}", slug(&group.id), slug(&flex.name)),
                    "Flex restore jobs unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/flexClusters/{}/backup/restoreJobs",
                            group.id, flex.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }
            let ok = has_completed_flex_restore(&flex.restore_jobs, cutoff, now);
            if ok {
                project_has_completed = true;
            }
            if scope_level == RestoreScopeLevel::Cluster {
                readable_units = readable_units.saturating_add(1);
                if !ok {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&flex.id], &flex.name),
                        format!(
                            "no-flex-restore-{}-{}",
                            slug(&group.id),
                            slug(&flex.name)
                        ),
                        "No recent completed Flex restore job",
                        format!(
                            "Flex cluster {} in project {} has zero completed restore jobs within {max_age_days} day(s).",
                            flex.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/flexClusters/{name}/backup/restoreJobs",
                    );
                } else {
                    facts.push(
                        format!("flex-restore-ok-{}-{}", slug(&group.id), slug(&flex.name)),
                        "Recent completed Flex restore job",
                        format!(
                            "Flex cluster {} in project {} completed a restore job within {max_age_days} day(s).",
                            flex.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/flexClusters/{name}/backup/restoreJobs",
                    );
                }
            }
        }

        if scope_level == RestoreScopeLevel::Project
            && project_has_eligible
            && project_fully_readable
        {
            readable_units = readable_units.saturating_add(1);
            if !project_has_completed {
                violations = violations.saturating_add(1);
                facts.push_failure(
                    resource("project", &[&group.id], &group.name),
                    format!("no-project-restore-{}", slug(&group.id)),
                    "No recent completed project restore job",
                    format!(
                        "Project {} ({}) has zero completed restore jobs within {max_age_days} day(s).",
                        group.name, group.id
                    ),
                    catalog::SOURCE,
                );
            } else {
                facts.push(
                    format!("project-restore-ok-{}", slug(&group.id)),
                    "Recent completed project restore job",
                    format!(
                        "Project {} ({}) has a completed restore job within {max_age_days} day(s).",
                        group.name, group.id
                    ),
                    catalog::SOURCE,
                );
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if readable_units == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {readable_units} readable restore scope(s) show a completed restore test within {max_age_days} day(s)."
        ),
        Outcome::Failed => format!(
            "Backup restore test check found {violations} readable scope(s) with no completed restore job within {max_age_days} day(s)."
        ),
        _ => "Backup restore history could not be fully read (M10+ restoreJobs requires Project Backup Manager; supply manual DR restore evidence on ORG_READ_ONLY).".to_owned(),
    };
    ctx.finish(
        catalog::BACKUP_RESTORE_TESTED,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

fn has_completed_dedicated_restore(
    jobs: &[RestoreJob],
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    jobs.iter().any(|job| {
        let valid_type = job.delivery_type.eq_ignore_ascii_case("automated")
            || job.delivery_type.eq_ignore_ascii_case("pointInTime");
        let not_failed = job.failed != Some(true) && job.cancelled != Some(true);
        let in_window = job
            .finished_at
            .is_some_and(|finished| finished >= cutoff && finished <= now);
        valid_type && not_failed && in_window
    })
}

fn has_completed_flex_restore(
    jobs: &[RestoreJob],
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    jobs.iter().any(|job| {
        let valid_type = job.delivery_type.eq_ignore_ascii_case("RESTORE");
        let completed = job
            .status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("COMPLETED"));
        let in_window = job
            .finished_at
            .is_some_and(|finished| finished >= cutoff && finished <= now);
        valid_type && completed && in_window
    })
}

/// Rule 23: `mongodb-atlas-cluster-hardening-process-args`.
pub(super) fn eval_cluster_hardening_process_args(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    record_cluster_listing_gaps(ctx, &mut facts, &mut coverage);

    let require_log_redaction = ctx.params.require_log_redaction == Some(true);
    let require_no_table_scan = ctx.params.require_no_table_scan == Some(true);
    let approved_grants: BTreeSet<&str> = ctx
        .params
        .approved_support_grants
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(String::as_str)
        .collect();
    let now = ctx.inputs.observed_at;

    let mut violations = 0usize;
    let mut evaluated = 0usize;

    for group in &ctx.inputs.groups {
        for flex in &group.flex_clusters {
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            facts.push_gap(
                format!("tier-flex-{}-{}", slug(&group.id), slug(&flex.name)),
                "Flex cluster lacks processArgs",
                format!(
                    "Flex cluster {} in project {} does not expose processArgs.",
                    flex.name, group.name
                ),
                "GET /api/atlas/v2/groups/{groupId}/flexClusters",
            );
        }

        for cluster in &group.clusters {
            if cluster.is_free_or_shared() {
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                facts.push_gap(
                    format!("tier-free-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Free/shared cluster lacks processArgs",
                    format!(
                        "Cluster {} ({}) in project {} does not support processArgs (requires M10+ dedicated).",
                        cluster.name, cluster.tier, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.is_unknown_tier() {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("tier-unknown-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster tier unknown",
                    format!(
                        "Cluster {} in project {} reported an omitted or unrecognized tier ('{}').",
                        cluster.name, group.name, cluster.tier
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters",
                );
                continue;
            }
            if cluster.paused {
                continue;
            }

            evaluated = evaluated.saturating_add(1);
            let grant_active = cluster
                .employee_access_grant
                .as_ref()
                .is_some_and(|grant| grant.expiration_time.is_some_and(|exp| exp > now));
            if grant_active {
                let name_lower = cluster.name.to_ascii_lowercase();
                let pair_lower = format!("{}:{name_lower}", group.id.to_ascii_lowercase());
                let id_lower = cluster.id.to_ascii_lowercase();
                let approved = approved_grants.contains(name_lower.as_str())
                    || approved_grants.contains(pair_lower.as_str())
                    || (!id_lower.is_empty() && approved_grants.contains(id_lower.as_str()));
                if !approved {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("support-grant-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Unapproved active MongoDB Support access grant",
                        format!(
                            "Cluster {} in project {} has an active temporary mongoDBEmployeeAccessGrant.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters",
                    );
                }
            }

            if require_log_redaction {
                match cluster.redact_client_log_data {
                    Some(true) => {}
                    Some(false) => {
                        violations = violations.saturating_add(1);
                        facts.push_failure(
                            resource("cluster", &[&cluster.id], &cluster.name),
                            format!("log-redact-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Client log redaction disabled",
                            format!(
                                "Cluster {} in project {} has redactClientLogData = false while requireLogRedaction is true.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters",
                        );
                    }
                    None => {
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        facts.push_gap(
                            format!("log-redact-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                            "Client log redaction flag omitted",
                            format!(
                                "Cluster {} in project {} omitted redactClientLogData while requireLogRedaction is true.",
                                cluster.name, group.name
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/clusters",
                        );
                    }
                }
            }

            if let Some(error) = cluster.process_args_error {
                coverage = coverage.and(true, coverage_reason(error));
                facts.push_gap(
                    format!("gap-procargs-{}-{}", slug(&group.id), slug(&cluster.name)),
                    "Cluster processArgs unreadable",
                    error_detail(
                        error,
                        catalog::GROUP_READ_ONLY,
                        &format!(
                            "GET /api/atlas/v2/groups/{}/clusters/{}/processArgs",
                            group.id, cluster.name
                        ),
                    ),
                    catalog::SOURCE,
                );
                continue;
            }

            let Some(args) = &cluster.process_args else {
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!(
                        "missing-procargs-{}-{}",
                        slug(&group.id),
                        slug(&cluster.name)
                    ),
                    "Cluster processArgs missing",
                    format!(
                        "Cluster {} in project {} did not return processArgs.",
                        cluster.name, group.name
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                );
                continue;
            };

            // On MongoDB Atlas, Allow Server-Side JavaScript (`processArgs.javascriptEnabled`) is
            // disabled by default on MongoDB 8.0+ clusters
            // (<https://www.mongodb.com/docs/atlas/cluster-additional-settings/>), whereas pre-8.0
            // Atlas clusters and self-managed `mongod` (`security.javascriptEnabled`) default to
            // enabled, and Atlas OpenAPI v2 `ClusterDescriptionProcessArgs20240805.javascriptEnabled`
            // (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>) declares no schema
            // default. Fail-closed 3VL: pass only on explicit `Some(false)`, fail on `Some(true)`,
            // and emit `SourceUnavailable` when omitted on the wire.
            match args.javascript_enabled {
                Some(false) => {
                    facts.push(
                        format!("js-disabled-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Server-side JavaScript disabled",
                        format!(
                            "Cluster {} in project {} has processArgs.javascriptEnabled = false.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
                Some(true) => {
                    violations = violations.saturating_add(1);
                    facts.push_failure(
                        resource("cluster", &[&cluster.id], &cluster.name),
                        format!("js-enabled-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Server-side JavaScript enabled",
                        format!(
                            "Cluster {} in project {} has processArgs.javascriptEnabled = true.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("js-missing-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "Server-side JavaScript setting omitted",
                        format!(
                            "Cluster {} in project {} omitted processArgs.javascriptEnabled (Atlas 8.0+ defaults disabled while pre-8.0 Atlas and self-managed mongod default enabled, and OpenAPI v2 declares no schema default; failing closed).",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                }
            }

            if require_no_table_scan {
                if cluster.is_infinite() {
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    facts.push_gap(
                        format!("infinite-notablescan-{}-{}", slug(&group.id), slug(&cluster.name)),
                        "noTableScan unsupported on Atlas Infinite",
                        format!(
                            "Atlas Infinite cluster {} in project {} does not support processArgs.noTableScan.",
                            cluster.name, group.name
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                    );
                } else {
                    match args.no_table_scan {
                        Some(true) => {}
                        Some(false) => {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("cluster", &[&cluster.id], &cluster.name),
                                format!(
                                    "notablescan-off-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "noTableScan disabled",
                                format!(
                                    "Cluster {} in project {} has processArgs.noTableScan = false while requireNoTableScan is true.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                            );
                        }
                        None => {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!(
                                    "notablescan-missing-{}-{}",
                                    slug(&group.id),
                                    slug(&cluster.name)
                                ),
                                "noTableScan flag omitted",
                                format!(
                                    "Cluster {} in project {} omitted processArgs.noTableScan while requireNoTableScan is true.",
                                    cluster.name, group.name
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/clusters/{clusterName}/processArgs",
                            );
                        }
                    }
                }
            }
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if has_no_cluster(ctx, &coverage) {
        Outcome::NotApplicable
    } else if evaluated == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {evaluated} dedicated M10+ cluster(s) disable server-side JavaScript and satisfy hardening checks."
        ),
        Outcome::Failed => format!(
            "Cluster hardening check found {violations} violation(s) across {evaluated} dedicated cluster(s)."
        ),
        Outcome::NotApplicable => NO_CLUSTER.to_owned(),
        _ => "Cluster hardening could not be verified across all clusters (Free/Flex tier gate, paused, omitted field, or read error).".to_owned(),
    };
    ctx.finish(
        catalog::CLUSTER_HARDENING_PROCESS_ARGS,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 24: `mongodb-atlas-cmk-private-networking`.
pub(super) fn eval_cmk_private_networking(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = ctx
        .inputs
        .groups
        .iter()
        .any(|group| group.encryption_at_rest.is_some());

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let mut violations = 0usize;
    let mut checked_kms = 0usize;

    for group in &ctx.inputs.groups {
        if let Some(error) = group.encryption_at_rest_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-ear-{}", slug(&group.id)),
                "Encryption at Rest unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/encryptionAtRest", group.id),
                ),
                catalog::SOURCE,
            );
            continue;
        }
        let Some(ear) = &group.encryption_at_rest else {
            coverage = coverage.and(observed_any, CoverageReason::NotStated);
            facts.push_gap(
                format!("missing-ear-{}", slug(&group.id)),
                "Encryption at Rest configuration missing",
                format!(
                    "Project {} ({}) did not return an Encryption at Rest configuration.",
                    group.name, group.id
                ),
                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
            );
            continue;
        };

        if let Some(aws) = &ear.aws_kms {
            match aws.enabled {
                Some(true) => {
                    checked_kms = checked_kms.saturating_add(1);
                    match aws.require_private_networking {
                        Some(true) => facts.push(
                            format!("aws-kms-private-{}", slug(&group.id)),
                            "AWS KMS private networking enforced",
                            format!(
                                "Project {} ({}) enforces requirePrivateNetworking = true for AWS KMS.",
                                group.name, group.id
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                        ),
                        Some(false) => {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("project", &[&group.id], &group.name),
                                format!("aws-kms-public-{}", slug(&group.id)),
                                "AWS KMS private networking disabled",
                                format!(
                                    "Project {} ({}) enables AWS KMS with requirePrivateNetworking = false.",
                                    group.name, group.id
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                            );
                        }
                        None => {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!("aws-kms-privnet-missing-{}", slug(&group.id)),
                                "AWS KMS requirePrivateNetworking omitted",
                                format!(
                                    "Project {} ({}) enables AWS KMS but omitted requirePrivateNetworking.",
                                    group.name, group.id
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                            );
                        }
                    }
                }
                Some(false) => {}
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("aws-kms-enabled-missing-{}", slug(&group.id)),
                        "AWS KMS enabled flag omitted",
                        format!(
                            "Project {} ({}) returned awsKms without an enabled flag.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
            }
        }

        if let Some(azure) = &ear.azure_key_vault {
            match azure.enabled {
                Some(true) => {
                    checked_kms = checked_kms.saturating_add(1);
                    match azure.require_private_networking {
                        Some(true) => facts.push(
                            format!("azure-kv-private-{}", slug(&group.id)),
                            "Azure Key Vault private networking enforced",
                            format!(
                                "Project {} ({}) enforces requirePrivateNetworking = true for Azure Key Vault.",
                                group.name, group.id
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                        ),
                        Some(false) => {
                            violations = violations.saturating_add(1);
                            facts.push_failure(
                                resource("project", &[&group.id], &group.name),
                                format!("azure-kv-public-{}", slug(&group.id)),
                                "Azure Key Vault private networking disabled",
                                format!(
                                    "Project {} ({}) enables Azure Key Vault with requirePrivateNetworking = false.",
                                    group.name, group.id
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                            );
                        }
                        None => {
                            coverage = coverage.and(true, CoverageReason::NotStated);
                            facts.push_gap(
                                format!("azure-kv-privnet-missing-{}", slug(&group.id)),
                                "Azure Key Vault requirePrivateNetworking omitted",
                                format!(
                                    "Project {} ({}) enables Azure Key Vault but omitted requirePrivateNetworking.",
                                    group.name, group.id
                                ),
                                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                            );
                        }
                    }
                }
                Some(false) => {}
                None => {
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("azure-kv-enabled-missing-{}", slug(&group.id)),
                        "Azure Key Vault enabled flag omitted",
                        format!(
                            "Project {} ({}) returned azureKeyVault without an enabled flag.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
                    );
                }
            }
        }

        if ear
            .google_cloud_kms
            .as_ref()
            .is_some_and(|gcp| gcp.enabled == Some(true))
        {
            facts.push(
                format!("gcp-kms-na-{}", slug(&group.id)),
                "Google Cloud KMS private networking not exposed",
                format!(
                    "Project {} ({}) uses Google Cloud KMS; Atlas OpenAPI does not expose requirePrivateNetworking for GCP KMS.",
                    group.name, group.id
                ),
                "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
            );
        }
    }

    if checked_kms == 0 && violations == 0 && coverage.state() == CoverageState::Complete {
        coverage = coverage.and(!ctx.inputs.groups.is_empty(), CoverageReason::OutOfLicence);
        facts.push_gap(
            "no-aws-azure-cmk",
            "No AWS KMS or Azure Key Vault CMK enabled",
            "No project has AWS KMS or Azure Key Vault CMK enabled (default encryption, GCP KMS, or Free/Flex clusters).",
            "GET /api/atlas/v2/groups/{groupId}/encryptionAtRest",
        );
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if checked_kms == 0 || coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {checked_kms} AWS KMS / Azure Key Vault CMK configuration(s) enforce private networking."
        ),
        Outcome::Failed => format!(
            "Found {violations} AWS KMS / Azure Key Vault CMK configuration(s) without requirePrivateNetworking."
        ),
        _ => "CMK private networking could not be judged (no AWS/Azure CMK enabled, omitted field, or read error)."
            .to_owned(),
    };
    ctx.finish(
        catalog::CMK_PRIVATE_NETWORKING,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// Rule 25: `mongodb-atlas-project-ai-and-data-explorer-settings`.
pub(super) fn eval_project_ai_and_data_explorer_settings(ctx: &EvalCtx<'_>) -> CheckResult {
    let mut facts = ctx.facts();
    let mut coverage = Coverage::complete();
    let scope = project_scope(ctx);

    let observed_any = ctx
        .inputs
        .groups
        .iter()
        .any(|group| group.settings.is_some());

    if let Some(error) = ctx.inputs.groups_error {
        coverage = coverage.and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }

    let require_gen_ai_disabled = ctx.params.require_gen_ai_disabled == Some(true);
    let require_de_disabled = ctx.params.require_data_explorer_disabled == Some(true);

    let mut violations = 0usize;
    let mut checked = 0usize;

    // Atlas OpenAPI v2 `GroupSettings`
    // (<https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2.json>):
    // `isDataExplorerGenAISampleDocumentPassingEnabled` declares `"default": false` in the schema,
    // while the other GenAI and Data Explorer flags omit a schema default. Enforce fail-closed 3VL
    // across all five flags: pass only on explicit `Some(false)`, fail on `Some(true)`, and emit
    // `SourceUnavailable` when omitted on the wire to avoid assuming an unreturned flag.
    for group in &ctx.inputs.groups {
        if let Some(error) = group.settings_error {
            coverage = coverage.and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-group-settings-{}", slug(&group.id)),
                "Project settings unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/settings", group.id),
                ),
                catalog::SOURCE,
            );
            continue;
        }
        let Some(settings) = &group.settings else {
            coverage = coverage.and(observed_any, CoverageReason::NotStated);
            facts.push_gap(
                format!("missing-group-settings-{}", slug(&group.id)),
                "Project settings missing",
                format!(
                    "Settings for project {} ({}) were not returned.",
                    group.name, group.id
                ),
                "GET /api/atlas/v2/groups/{groupId}/settings",
            );
            continue;
        };

        checked = checked.saturating_add(1);
        let mut group_violated = false;
        let mut group_undecided = false;

        match settings.is_data_explorer_gen_ai_sample_document_passing_enabled {
            Some(false) => {}
            Some(true) => {
                violations = violations.saturating_add(1);
                group_violated = true;
                facts.push_failure(
                    resource("project", &[&group.id], &group.name),
                    format!("genai-sample-{}", slug(&group.id)),
                    "Data Explorer GenAI sample document passing enabled",
                    format!(
                        "Project {} ({}) enables isDataExplorerGenAISampleDocumentPassingEnabled.",
                        group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/settings",
                );
            }
            None => {
                group_undecided = true;
                coverage = coverage.and(true, CoverageReason::NotStated);
                facts.push_gap(
                    format!("genai-sample-missing-{}", slug(&group.id)),
                    "Data Explorer GenAI sample document passing flag omitted",
                    format!(
                        "Project {} ({}) omitted isDataExplorerGenAISampleDocumentPassingEnabled.",
                        group.name, group.id
                    ),
                    "GET /api/atlas/v2/groups/{groupId}/settings",
                );
            }
        }

        if require_gen_ai_disabled {
            for (flag_key, flag_name, value) in [
                (
                    "genai-de",
                    "isDataExplorerGenAIFeaturesEnabled",
                    settings.is_data_explorer_gen_ai_features_enabled,
                ),
                (
                    "genai-cluster",
                    "isClusterAiAssistantEnabled",
                    settings.is_cluster_ai_assistant_enabled,
                ),
                (
                    "genai-home",
                    "isAtlasHomePageAiAssistantEnabled",
                    settings.is_atlas_home_page_ai_assistant_enabled,
                ),
            ] {
                match value {
                    Some(false) => {}
                    Some(true) => {
                        violations = violations.saturating_add(1);
                        group_violated = true;
                        facts.push_failure(
                            resource("project", &[&group.id], &group.name),
                            format!("{flag_key}-{}", slug(&group.id)),
                            "Project GenAI feature enabled",
                            format!(
                                "Project {} ({}) enables {flag_name} while requireGenAiDisabled is true.",
                                group.name, group.id
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/settings",
                        );
                    }
                    None => {
                        group_undecided = true;
                        coverage = coverage.and(true, CoverageReason::NotStated);
                        facts.push_gap(
                            format!("{flag_key}-missing-{}", slug(&group.id)),
                            "Project GenAI feature flag omitted",
                            format!(
                                "Project {} ({}) omitted {flag_name} while requireGenAiDisabled is true.",
                                group.name, group.id
                            ),
                            "GET /api/atlas/v2/groups/{groupId}/settings",
                        );
                    }
                }
            }
        }

        if require_de_disabled {
            match settings.is_data_explorer_enabled {
                Some(false) => {}
                Some(true) => {
                    violations = violations.saturating_add(1);
                    group_violated = true;
                    facts.push_failure(
                        resource("project", &[&group.id], &group.name),
                        format!("data-explorer-{}", slug(&group.id)),
                        "Data Explorer enabled",
                        format!(
                            "Project {} ({}) has isDataExplorerEnabled=true while requireDataExplorerDisabled is true.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/settings",
                    );
                }
                None => {
                    group_undecided = true;
                    coverage = coverage.and(true, CoverageReason::NotStated);
                    facts.push_gap(
                        format!("data-explorer-missing-{}", slug(&group.id)),
                        "Data Explorer flag omitted",
                        format!(
                            "Project {} ({}) omitted isDataExplorerEnabled while requireDataExplorerDisabled is true.",
                            group.name, group.id
                        ),
                        "GET /api/atlas/v2/groups/{groupId}/settings",
                    );
                }
            }
        }

        if !group_violated && !group_undecided {
            facts.push(
                format!("group-settings-ok-{}", slug(&group.id)),
                "Project AI and Data Explorer settings compliant",
                format!(
                    "Project {} ({}) blocks GenAI sample document passing (dataExplorer={:?}).",
                    group.name, group.id, settings.is_data_explorer_enabled
                ),
                "GET /api/atlas/v2/groups/{groupId}/settings",
            );
        }
    }

    let outcome = if violations > 0 {
        Outcome::Failed
    } else if coverage.state() != CoverageState::Complete {
        Outcome::InsufficientEvidence
    } else if checked == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    };
    let description = match outcome {
        Outcome::Passed => format!(
            "All {checked} project(s) block sending sample database documents to third-party GenAI services."
        ),
        Outcome::Failed => format!(
            "Project AI and Data Explorer settings check found {violations} violation(s) across {checked} project(s)."
        ),
        Outcome::NotApplicable => "No projects exist in the organization to check.".to_owned(),
        Outcome::InsufficientEvidence => {
            "Project settings could not be verified for one or more projects.".to_owned()
        }
    };
    ctx.finish(
        catalog::PROJECT_AI_AND_DATA_EXPLORER_SETTINGS,
        scope,
        None,
        coverage,
        outcome,
        facts,
        description,
    )
}

/// How long Atlas can take for the first daily snapshot of a new cluster.
const FIRST_SNAPSHOT_HOURS: i64 = 24;

/// The description of a cluster rule when the organization has no cluster at all.
const NO_CLUSTER: &str = "The organization's projects have no cluster to check.";

/// Whether every project was read in full and none has a cluster, so a cluster rule has nothing
/// to judge. Paused and Free clusters count as clusters.
fn has_no_cluster(ctx: &EvalCtx<'_>, coverage: &Coverage) -> bool {
    coverage.state() == CoverageState::Complete
        && ctx
            .inputs
            .groups
            .iter()
            .all(|group| group.clusters.is_empty() && group.flex_clusters.is_empty())
}

fn is_new(created: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    created.is_some_and(|created| {
        now.signed_duration_since(created) < Duration::hours(FIRST_SNAPSHOT_HOURS)
    })
}

fn record_cluster_listing_gaps(
    ctx: &EvalCtx<'_>,
    facts: &mut super::Facts,
    coverage: &mut Coverage,
) {
    let observed_any = ctx.inputs.groups.iter().any(|group| {
        group.clusters_error.is_none()
            || !group.clusters.is_empty()
            || group.flex_clusters_error.is_none()
            || !group.flex_clusters.is_empty()
    });
    if let Some(error) = ctx.inputs.groups_error {
        *coverage = coverage.clone().and(observed_any, coverage_reason(error));
        facts.push_gap(
            "gap-groups",
            "Organization projects unreadable",
            error_detail(
                error,
                catalog::ORG_MEMBER,
                "GET /api/atlas/v2/orgs/{orgId}/groups",
            ),
            catalog::SOURCE,
        );
    }
    for group in &ctx.inputs.groups {
        if let Some(error) = group.clusters_error {
            *coverage = coverage.clone().and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-clusters-{}", slug(&group.id)),
                "Project dedicated clusters unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/clusters", group.id),
                ),
                catalog::SOURCE,
            );
        }
        if let Some(error) = group.flex_clusters_error {
            *coverage = coverage.clone().and(observed_any, coverage_reason(error));
            facts.push_gap(
                format!("gap-flex-{}", slug(&group.id)),
                "Project Flex clusters unreadable",
                error_detail(
                    error,
                    catalog::GROUP_READ_ONLY,
                    &format!("GET /api/atlas/v2/groups/{}/flexClusters", group.id),
                ),
                catalog::SOURCE,
            );
        }
    }
}
