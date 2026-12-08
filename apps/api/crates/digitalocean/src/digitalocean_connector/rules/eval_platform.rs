//! Evaluators for DigitalOcean rules 13–22: Managed Databases and DigitalOcean Kubernetes (DOKS).

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};

use super::{
    DATABASE_BACKUPS_PRESENT, DATABASE_HIGH_AVAILABILITY, DATABASE_LOGSINK_AND_AUDIT_LOGGING,
    DATABASE_SUPPORTED_VERSION, DATABASE_TLS_ENFORCED, DATABASE_TRUSTED_SOURCES_RESTRICTED,
    DOKS_HA_AND_SURGE_UPGRADE, DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL,
    DOKS_SSO_ENFORCED, DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, Evaluation, Inputs, PERMS_DATABASE,
    PERMS_DATABASE_HA, PERMS_DOKS, PERMS_DOKS_HA, PERMS_DOKS_NET, Parameters,
    checked_future_cutoff, checked_hours, is_unrestricted_cidr, obs,
};
use crate::connector_contract::{Coverage, CoverageReason, CoverageState, Outcome};

/// DigitalOcean Managed Database engines with included daily automated backups.
fn supports_managed_backups(engine: &str) -> bool {
    matches!(
        engine.trim().to_ascii_lowercase().as_str(),
        "pg" | "advanced_pg" | "mysql" | "advanced_mysql" | "mongodb" | "opensearch"
    )
}

fn is_cache_engine(engine: &str) -> bool {
    matches!(
        engine.trim().to_ascii_lowercase().as_str(),
        "redis" | "valkey"
    )
}

fn is_ha_capable_edition(engine: &str) -> bool {
    matches!(
        engine.trim().to_ascii_lowercase().as_str(),
        "advanced_pg" | "advanced_mysql"
    )
}

/// Rule 13: `digitalocean-database-trusted-sources-restricted`.
pub(super) fn database_trusted_sources_restricted(
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let mut failing = 0_usize;

    for db in &inputs.databases {
        if let Some(err) = db.firewall_error {
            coverage = coverage.and(true, err.coverage_reason());
            observations.push(obs(
                format!("db-fw-err-{}", db.id),
                format!("Database {} firewall error", db.name),
                err.describe(PERMS_DATABASE),
                format!("GET /v2/databases/{}/firewall", db.id),
                observed_at,
            ));
            continue;
        }
        let Some(rules) = db.firewall_rules.as_ref() else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            observations.push(obs(
                format!("db-fw-missing-{}", db.id),
                format!("Database {} firewall missing", db.name),
                "Trusted Sources rules were not returned for this cluster.".to_owned(),
                format!("GET /v2/databases/{}/firewall", db.id),
                observed_at,
            ));
            continue;
        };
        let wildcard = rules.iter().any(|r| {
            r.rule_type.trim().eq_ignore_ascii_case("ip_addr") && is_unrestricted_cidr(&r.value)
        });
        let non_compliant = rules.is_empty() || wildcard;
        if non_compliant {
            failing = failing.saturating_add(1);
        }
        observations.push(obs(
            format!("db-fw-{}", db.id),
            format!("Database {} ({})", db.name, db.engine),
            format!(
                "id={}, region={}, rules_count={}, allows_wildcard={} — {}.",
                db.id,
                db.region,
                rules.len(),
                wildcard,
                if rules.is_empty() {
                    "FAIL: empty Trusted Sources allows any internet IP"
                } else if wildcard {
                    "FAIL: Trusted Sources allows 0.0.0.0/0 or ::/0"
                } else {
                    "PASS"
                }
            ),
            format!("GET /v2/databases/{}/firewall", db.id),
            observed_at,
        ));
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_TRUSTED_SOURCES_RESTRICTED,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) for Trusted Sources; {failing} unrestricted.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 14: `digitalocean-database-tls-enforced`.
pub(super) fn database_tls_enforced(inputs: &Inputs, observed_at: DateTime<Utc>) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let mut failing = 0_usize;
    let mut undetermined = false;

    for db in &inputs.databases {
        let engine_lower = db.engine.trim().to_ascii_lowercase();
        let conn_ssl_fail =
            db.connection_ssl == Some(false) || db.private_connection_ssl == Some(false);
        let conn_ssl_unknown = db.connection_ssl.is_none();

        let mut cache_ssl_fail = false;
        let mut cache_ssl_unknown = false;
        if is_cache_engine(&engine_lower) {
            if let Some(err) = db.config_error {
                coverage = coverage.and(true, err.coverage_reason());
                observations.push(obs(
                    format!("db-cfg-err-{}", db.id),
                    format!("Database {} config error", db.name),
                    err.describe(PERMS_DATABASE),
                    format!("GET /v2/databases/{}/config", db.id),
                    observed_at,
                ));
                cache_ssl_unknown = true;
            } else {
                let flag = if engine_lower == "redis" {
                    db.redis_ssl
                } else {
                    db.valkey_ssl
                };
                match flag {
                    Some(true) => {}
                    Some(false) => cache_ssl_fail = true,
                    None => cache_ssl_unknown = true,
                }
            }
        }

        if conn_ssl_fail || cache_ssl_fail {
            failing = failing.saturating_add(1);
        } else if conn_ssl_unknown || cache_ssl_unknown {
            undetermined = true;
        }

        observations.push(obs(
            format!("db-tls-{}", db.id),
            format!("Database {} ({})", db.name, db.engine),
            format!(
                "id={}, connection.ssl={:?}, private_connection.ssl={:?}, redis_ssl={:?}, valkey_ssl={:?} — {}.",
                db.id,
                db.connection_ssl,
                db.private_connection_ssl,
                db.redis_ssl,
                db.valkey_ssl,
                if conn_ssl_fail || cache_ssl_fail {
                    "FAIL: TLS not enforced"
                } else if conn_ssl_unknown || cache_ssl_unknown {
                    "INSUFFICIENT: SSL state omitted"
                } else {
                    "PASS"
                }
            ),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_TLS_ENFORCED,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) for TLS enforcement; {failing} non-compliant.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 15: `digitalocean-database-supported-version`.
pub(super) fn database_supported_version(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases",
            observed_at,
        ));
    }
    if let Some(err) = inputs.database_options_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "database-options-error",
            "Managed Database options error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases/options",
            observed_at,
        ));
    }

    // Zero lead time means strictly comparing against DigitalOcean's published version_end_of_life
    // date (no invented warning window).
    let warning_days = params.eol_warning_days.unwrap_or(0);
    let Some(cutoff) = checked_future_cutoff(observed_at, warning_days) else {
        observations.push(obs(
            "param-eol-warning-days",
            "Out-of-range parameter: eolWarningDays",
            format!("eolWarningDays={warning_days} exceeds representable calendar date range."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: DATABASE_SUPPORTED_VERSION,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failing_count: 0,
            observations,
            description: format!("eolWarningDays={warning_days} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let mut failing = 0_usize;
    let mut undetermined = false;

    // `GET /v2/databases/options` publishes both `options.<engine>.versions` and
    // `version_availability.<engine>[]`. Verify every cluster against `options.<engine>.versions`
    // as well as EOL timestamps so unsupported versions without EOL entries never pass silently.
    // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
    for db in &inputs.databases {
        let engine_lower = db.engine.trim().to_ascii_lowercase();
        let base_engine = engine_lower
            .strip_prefix("advanced_")
            .unwrap_or(&engine_lower);
        let supported_versions = inputs
            .database_supported_versions
            .get(&engine_lower)
            .or_else(|| inputs.database_supported_versions.get(base_engine))
            .filter(|versions| !versions.is_empty());

        let option_eol = inputs
            .database_options
            .iter()
            .find(|opt| {
                (opt.engine.eq_ignore_ascii_case(&engine_lower)
                    || opt.engine.eq_ignore_ascii_case(base_engine))
                    && opt.version.eq_ignore_ascii_case(&db.version)
            })
            .and_then(|opt| opt.end_of_life);
        let eol = db.version_end_of_life.or(option_eol);
        let past_or_near_eol = eol.is_some_and(|date| date <= cutoff);
        let unsupported_by_options = supported_versions.is_some_and(|versions| {
            !versions
                .iter()
                .any(|v| v.trim().eq_ignore_ascii_case(db.version.trim()))
        });
        let version_unconfirmed = eol.is_none() && supported_versions.is_none();
        let has_maint = db
            .maintenance_window_day
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty())
            && db
                .maintenance_window_hour
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty());
        let non_compliant = past_or_near_eol || unsupported_by_options || !has_maint;
        if non_compliant {
            failing = failing.saturating_add(1);
        } else if version_unconfirmed {
            undetermined = true;
        }
        observations.push(obs(
            format!("db-ver-{}", db.id),
            format!("Database {} ({} {})", db.name, db.engine, db.version),
            format!(
                "id={}, eol={}, in_supported_options={}, warning_days={}, maintenance_window={} — {}.",
                db.id,
                eol.map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                supported_versions.map_or("unknown", |_| {
                    if unsupported_by_options { "false" } else { "true" }
                }),
                warning_days,
                has_maint,
                if past_or_near_eol {
                    "FAIL: engine version past or within EOL window"
                } else if unsupported_by_options {
                    "FAIL: engine version not listed in supported /v2/databases/options versions"
                } else if !has_maint {
                    "FAIL: weekly maintenance window not configured"
                } else if version_unconfirmed {
                    "insufficientEvidence: neither EOL timestamp nor engine supported versions catalog available"
                } else {
                    "PASS"
                }
            ),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_SUPPORTED_VERSION,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) for supported versions; {failing} non-compliant.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 16: `digitalocean-database-backups-present`.
pub(super) fn database_backups_present(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let Some(max_hours) = params.max_backup_age_hours else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-backup-age-hours",
            "Missing parameter: maxBackupAgeHours",
            "Configure maxBackupAgeHours to evaluate Managed Database automated backup freshness."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: DATABASE_BACKUPS_PRESENT,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failing_count: 0,
            observations,
            description: "maxBackupAgeHours parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum backup age"],
        };
    };

    let Some(limit) = checked_hours(observed_at, max_hours) else {
        observations.push(obs(
            "param-max-backup-age-hours",
            "Out-of-range parameter: maxBackupAgeHours",
            format!("maxBackupAgeHours={max_hours} exceeds representable calendar duration."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: DATABASE_BACKUPS_PRESENT,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failing_count: 0,
            observations,
            description: format!("maxBackupAgeHours={max_hours} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let newborn_window = TimeDelta::hours(24);
    let mut failing = 0_usize;
    let mut undetermined = false;

    for db in &inputs.databases {
        let engine_lower = db.engine.trim().to_ascii_lowercase();
        let is_cache = is_cache_engine(&engine_lower);
        let native_backups = supports_managed_backups(&engine_lower);
        if !native_backups && !is_cache {
            undetermined = true;
            observations.push(obs(
                format!("db-bak-{}", db.id),
                format!("Database {} ({})", db.name, db.engine),
                format!(
                    "id={} uses engine '{}' without DigitalOcean-managed backup API — insufficientEvidence.",
                    db.id, db.engine
                ),
                "GET /v2/databases",
                observed_at,
            ));
            continue;
        }
        if is_cache {
            if let Some(err) = db.config_error {
                coverage = coverage.and(true, err.coverage_reason());
                observations.push(obs(
                    format!("db-bak-cfg-err-{}", db.id),
                    format!("Database {} config error", db.name),
                    err.describe(PERMS_DATABASE),
                    format!("GET /v2/databases/{}/config", db.id),
                    observed_at,
                ));
                continue;
            }
            let persistence = if engine_lower == "redis" {
                db.redis_persistence.as_deref()
            } else {
                db.valkey_persistence.as_deref()
            };
            match persistence.map(str::trim) {
                Some(p) if p.eq_ignore_ascii_case("rdb") => {}
                Some(p) if p.eq_ignore_ascii_case("off") => {
                    failing = failing.saturating_add(1);
                    observations.push(obs(
                        format!("db-bak-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, persistence=off — FAIL: RDB backups disabled.",
                            db.id
                        ),
                        format!("GET /v2/databases/{}/config", db.id),
                        observed_at,
                    ));
                    continue;
                }
                other => {
                    undetermined = true;
                    observations.push(obs(
                        format!("db-bak-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, persistence={other:?} — persistence mode undetermined.",
                            db.id
                        ),
                        format!("GET /v2/databases/{}/config", db.id),
                        observed_at,
                    ));
                    continue;
                }
            }
        }

        if let Some(err) = db.backups_error {
            coverage = coverage.and(true, err.coverage_reason());
            observations.push(obs(
                format!("db-bak-err-{}", db.id),
                format!("Database {} backups error", db.name),
                err.describe(PERMS_DATABASE),
                format!("GET /v2/databases/{}/backups", db.id),
                observed_at,
            ));
            continue;
        }
        let Some(backups) = db.backups.as_ref() else {
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
            continue;
        };
        let newest = backups.iter().map(|b| b.created_at).max();
        match newest {
            None => {
                let is_newborn = db
                    .created_at
                    .is_some_and(|c| observed_at.signed_duration_since(c) < newborn_window);
                if is_newborn {
                    undetermined = true;
                    observations.push(obs(
                        format!("db-bak-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={} is less than 24h old and has no first daily backup yet — insufficientEvidence.",
                            db.id
                        ),
                        format!("GET /v2/databases/{}/backups", db.id),
                        observed_at,
                    ));
                } else {
                    failing = failing.saturating_add(1);
                    observations.push(obs(
                        format!("db-bak-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!("id={}, backup_count=0 — FAIL: no backups found.", db.id),
                        format!("GET /v2/databases/{}/backups", db.id),
                        observed_at,
                    ));
                }
            }
            Some(ts) => {
                let age = observed_at.signed_duration_since(ts);
                let age_hours = age.num_hours().max(0);
                let stale = age > limit;
                if stale {
                    failing = failing.saturating_add(1);
                }
                observations.push(obs(
                    format!("db-bak-{}", db.id),
                    format!("Database {} ({})", db.name, db.engine),
                    format!(
                        "id={}, backups={}, newest={}, age={}h (limit {}h) — {}.",
                        db.id,
                        backups.len(),
                        ts.to_rfc3339(),
                        age_hours,
                        max_hours,
                        if stale {
                            "FAIL: backup too old"
                        } else {
                            "PASS"
                        }
                    ),
                    format!("GET /v2/databases/{}/backups", db.id),
                    observed_at,
                ));
            }
        }
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_BACKUPS_PRESENT,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) against {max_hours}h backup limit; {failing} non-compliant.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 17: `digitalocean-database-high-availability`.
pub(super) fn database_high_availability(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE_HA),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let prod_ids: BTreeSet<&str> = params
        .production_database_cluster_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let prod_projects: BTreeSet<&str> = params
        .production_project_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let prod_tags: BTreeSet<&str> = params
        .production_tags
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();

    if prod_ids.is_empty() && prod_projects.is_empty() && prod_tags.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-db-ha-scope",
            "Missing production database scope",
            "Configure productionDatabaseClusterIds, productionProjectIds, or productionTags to identify production clusters for HA evaluation."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: DATABASE_HIGH_AVAILABILITY,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failing_count: 0,
            observations,
            description: "No production Managed Database scope parameters configured.".to_owned(),
            blocking_settings: vec![
                "Production database cluster IDs",
                "Production project IDs",
                "Production tags",
            ],
        };
    }

    let mut evaluated_count = 0_usize;
    let mut failing = 0_usize;
    let mut plan_gated = false;

    for db in &inputs.databases {
        let in_scope = prod_ids.contains(db.id.trim().to_ascii_lowercase().as_str())
            || db
                .project_id
                .as_deref()
                .is_some_and(|p| prod_projects.contains(p.trim().to_ascii_lowercase().as_str()))
            || db
                .tags
                .iter()
                .any(|t| prod_tags.contains(t.trim().to_ascii_lowercase().as_str()));
        if !in_scope {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        if db.num_nodes >= 2 && db.has_standby_connection {
            observations.push(obs(
                format!("db-ha-{}", db.id),
                format!("Database {} ({})", db.name, db.engine),
                format!(
                    "id={}, num_nodes={}, standby_connection=present — PASS.",
                    db.id, db.num_nodes
                ),
                "GET /v2/databases",
                observed_at,
            ));
        } else if is_ha_capable_edition(&db.engine) {
            failing = failing.saturating_add(1);
            observations.push(obs(
                format!("db-ha-{}", db.id),
                format!("Database {} ({})", db.name, db.engine),
                format!(
                    "id={}, engine={}, num_nodes={}, standby_connection={} — FAIL: HA-capable Advanced Edition cluster lacks standby node.",
                    db.id, db.engine, db.num_nodes, db.has_standby_connection
                ),
                "GET /v2/databases",
                observed_at,
            ));
        } else {
            plan_gated = true;
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            observations.push(obs(
                format!("db-ha-{}", db.id),
                format!("Database {} ({})", db.name, db.engine),
                format!(
                    "id={}, engine={}, num_nodes={} — insufficientEvidence (OutOfLicence): standby HA nodes are a paid add-on and require Advanced Edition on new Standard PG/MySQL clusters.",
                    db.id, db.engine, db.num_nodes
                ),
                "GET /v2/databases",
                observed_at,
            ));
        }
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if plan_gated {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_HIGH_AVAILABILITY,
        coverage,
        evaluated,
        evaluated_count,
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {evaluated_count} production Managed Database cluster(s) for HA; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 18: `digitalocean-database-logsink-and-audit-logging`.
pub(super) fn database_logsink_and_audit_logging(
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.databases.is_empty();
    if let Some(err) = inputs.databases_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "databases-error",
            "Managed Databases listing error",
            err.describe(PERMS_DATABASE),
            "GET /v2/databases",
            observed_at,
        ));
    }

    let mut failing = 0_usize;
    let mut undetermined = false;

    for db in &inputs.databases {
        if let Some(err) = db.config_error {
            coverage = coverage.and(true, err.coverage_reason());
            observations.push(obs(
                format!("db-audit-cfg-err-{}", db.id),
                format!("Database {} config error", db.name),
                err.describe(PERMS_DATABASE),
                format!("GET /v2/databases/{}/config", db.id),
                observed_at,
            ));
        }
        if let Some(err) = db.logsink_error {
            coverage = coverage.and(true, err.coverage_reason());
            observations.push(obs(
                format!("db-logsink-err-{}", db.id),
                format!("Database {} logsink error", db.name),
                err.describe(PERMS_DATABASE),
                format!("GET /v2/databases/{}/logsink", db.id),
                observed_at,
            ));
        }

        let engine_lower = db.engine.trim().to_ascii_lowercase();
        let mut cluster_failed = false;
        let mut cluster_insuff_reason: Option<String> = None;

        // 1. Engine-native audit logging (free on PG/OpenSearch)
        match engine_lower.as_str() {
            "pg" | "advanced_pg" => match db.pgaudit_enabled {
                Some(true) => {}
                Some(false) => cluster_failed = true,
                None => {
                    undetermined = true;
                    cluster_insuff_reason = Some("pgaudit.feature_enabled not returned".to_owned());
                }
            },
            "opensearch" => match db.opensearch_security_audit {
                Some(true) => {}
                Some(false) => cluster_failed = true,
                None => {
                    undetermined = true;
                    cluster_insuff_reason = Some("enable_security_audit not returned".to_owned());
                }
            },
            _ => {
                undetermined = true;
                cluster_insuff_reason = Some(format!(
                    "engine '{}' exposes no audit flag in /config",
                    db.engine
                ));
            }
        }

        // 2. Attached logsinks (paid external/OpenSearch destination)
        let mut rsyslog_insecure = false;
        let mut sink_count = 0_usize;
        if let Some(sinks) = db.logsinks.as_ref() {
            sink_count = sinks.len();
            if sinks.is_empty() {
                undetermined = true;
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                cluster_insuff_reason.get_or_insert_with(|| {
                    "zero Logsinks configured (paid OpenSearch/external SIEM forwarding not subscribed)"
                        .to_owned()
                });
            } else {
                for sink in sinks {
                    if sink.sink_type.trim().eq_ignore_ascii_case("rsyslog") {
                        match sink.rsyslog_tls {
                            Some(false) => {
                                rsyslog_insecure = true;
                                cluster_failed = true;
                            }
                            None => {
                                undetermined = true;
                                cluster_insuff_reason.get_or_insert_with(|| {
                                    "rsyslog logsink tls flag omitted by API".to_owned()
                                });
                            }
                            Some(true) => {}
                        }
                    }
                }
            }
        } else if db.logsink_error.is_none() {
            undetermined = true;
            coverage = coverage.and(true, CoverageReason::SourceUnavailable);
        }

        if cluster_failed {
            failing = failing.saturating_add(1);
        }
        observations.push(obs(
            format!("db-logsink-{}", db.id),
            format!("Database {} ({})", db.name, db.engine),
            format!(
                "id={}, pgaudit={:?}, opensearch_audit={:?}, logsinks={}, rsyslog_insecure={} — {}.",
                db.id,
                db.pgaudit_enabled,
                db.opensearch_security_audit,
                sink_count,
                rsyslog_insecure,
                if cluster_failed {
                    "FAIL: audit logging disabled or rsyslog TLS disabled".to_owned()
                } else if let Some(reason) = cluster_insuff_reason {
                    format!("INSUFFICIENT: {reason}")
                } else {
                    "PASS".to_owned()
                }
            ),
            format!("GET /v2/databases/{}/logsink", db.id),
            observed_at,
        ));
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DATABASE_LOGSINK_AND_AUDIT_LOGGING,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) for audit logging and Logsinks; {failing} failed.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 19: `digitalocean-doks-supported-version-and-auto-upgrade`.
pub(super) fn doks_supported_version_and_auto_upgrade(
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.doks_clusters.is_empty();
    if let Some(err) = inputs.doks_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "doks-error",
            "DOKS clusters listing error",
            err.describe(PERMS_DOKS),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }
    if let Some(err) = inputs.doks_options_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "doks-options-error",
            "DOKS options error",
            err.describe(PERMS_DOKS),
            "GET /v2/kubernetes/options",
            observed_at,
        ));
    }

    let supported: BTreeSet<&str> = inputs
        .doks_supported_versions
        .iter()
        .map(String::as_str)
        .collect();
    let mut failing = 0_usize;
    let mut missing_options = false;

    for cluster in &inputs.doks_clusters {
        let version_supported = if supported.is_empty() {
            missing_options = true;
            true
        } else {
            supported.contains(cluster.version.as_str())
        };
        let has_maint = cluster
            .maintenance_policy_day
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty())
            && cluster
                .maintenance_policy_start_time
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
        let non_compliant = !version_supported || !cluster.auto_upgrade || !has_maint;
        if non_compliant {
            failing = failing.saturating_add(1);
        }
        observations.push(obs(
            format!("doks-ver-{}", cluster.id),
            format!("DOKS {}", cluster.name),
            format!(
                "id={}, version={}, supported={}, auto_upgrade={}, maintenance_policy={} — {}.",
                cluster.id,
                cluster.version,
                version_supported,
                cluster.auto_upgrade,
                has_maint,
                if non_compliant { "FAIL" } else { "PASS" }
            ),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_options {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} DOKS cluster(s) for supported version and auto-upgrade; {failing} non-compliant.",
            inputs.doks_clusters.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 20: `digitalocean-doks-ha-and-surge-upgrade`.
pub(super) fn doks_ha_and_surge_upgrade(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.doks_error {
        coverage = coverage.and(!inputs.doks_clusters.is_empty(), err.coverage_reason());
        observations.push(obs(
            "doks-error",
            "DOKS clusters listing error",
            err.describe(PERMS_DOKS_HA),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }

    let prod_ids: BTreeSet<&str> = params
        .production_doks_cluster_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let prod_tags: BTreeSet<&str> = params
        .production_tags
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();

    if prod_ids.is_empty() && prod_tags.is_empty() {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-doks-ha-scope",
            "Missing production DOKS scope",
            "Configure productionDoksClusterIds or productionTags to identify production DOKS clusters."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: DOKS_HA_AND_SURGE_UPGRADE,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failing_count: 0,
            observations,
            description: "No production DOKS scope parameters configured.".to_owned(),
            blocking_settings: vec!["Production DOKS cluster IDs", "Production tags"],
        };
    }

    let mut evaluated_count = 0_usize;
    let mut failing = 0_usize;
    let mut ha_unsubscribed = false;

    for cluster in &inputs.doks_clusters {
        let in_scope = prod_ids.contains(cluster.id.trim().to_ascii_lowercase().as_str())
            || cluster
                .tags
                .iter()
                .any(|t| prod_tags.contains(t.trim().to_ascii_lowercase().as_str()));
        if !in_scope {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        if !cluster.surge_upgrade {
            failing = failing.saturating_add(1);
            observations.push(obs(
                format!("doks-ha-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, surge_upgrade=false, ha={} — FAIL: surge upgrades are $0 and disabled.",
                    cluster.id, cluster.ha
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        } else if !cluster.ha {
            ha_unsubscribed = true;
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            observations.push(obs(
                format!("doks-ha-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, surge_upgrade=true, ha=false — insufficientEvidence (OutOfLicence): HA control plane is a paid $40/mo add-on.",
                    cluster.id
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        } else {
            observations.push(obs(
                format!("doks-ha-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!("id={}, surge_upgrade=true, ha=true — PASS.", cluster.id),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        }
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if ha_unsubscribed {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DOKS_HA_AND_SURGE_UPGRADE,
        coverage,
        evaluated,
        evaluated_count,
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {evaluated_count} production DOKS cluster(s) for HA and surge upgrades; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 21: `digitalocean-doks-network-isolation-and-control-plane-firewall`.
pub(super) fn doks_network_isolation_and_cpf(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.doks_clusters.is_empty();
    if let Some(err) = inputs.doks_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "doks-error",
            "DOKS clusters listing error",
            err.describe(PERMS_DOKS_NET),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }
    if let Some(err) = inputs.vpcs_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "vpcs-error",
            "VPC read error for DOKS",
            err.describe(PERMS_DOKS_NET),
            "GET /v2/vpcs",
            observed_at,
        ));
    }

    let require_isolated = params.require_isolated_workers.unwrap_or(false);
    let mut failing = 0_usize;
    let mut gated = false;

    for cluster in &inputs.doks_clusters {
        let has_vpc = cluster
            .vpc_uuid
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let cpf_wildcard = cluster.control_plane_firewall.as_ref().is_some_and(|cpf| {
            cpf.enabled
                && cpf
                    .allowed_addresses
                    .iter()
                    .any(|addr| is_unrestricted_cidr(addr))
        });
        let cpf_active_and_restricted = cluster
            .control_plane_firewall
            .as_ref()
            .is_some_and(|cpf| cpf.enabled && !cpf_wildcard);

        if !has_vpc || cpf_wildcard {
            failing = failing.saturating_add(1);
            observations.push(obs(
                format!("doks-net-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, has_vpc={}, cpf_wildcard={} — FAIL: missing VPC attachment or active Control Plane Firewall allows 0.0.0.0/0.",
                    cluster.id, has_vpc, cpf_wildcard
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        } else if !cpf_active_and_restricted {
            gated = true;
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            observations.push(obs(
                format!("doks-net-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, vpc_uuid={:?}, isolated_workers={} — insufficientEvidence (OutOfLicence): Control Plane Firewall is invite-only early availability and is absent or disabled.",
                    cluster.id, cluster.vpc_uuid, cluster.isolated_workers
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        } else if require_isolated && !cluster.isolated_workers {
            gated = true;
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            observations.push(obs(
                format!("doks-net-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, isolated_workers=false — insufficientEvidence (OutOfLicence): Isolated Worker Nodes require a paid VPC NAT Gateway.",
                    cluster.id
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        } else {
            observations.push(obs(
                format!("doks-net-{}", cluster.id),
                format!("DOKS {}", cluster.name),
                format!(
                    "id={}, vpc_uuid={:?}, control_plane_firewall=enabled (restricted), isolated_workers={} — PASS.",
                    cluster.id, cluster.vpc_uuid, cluster.isolated_workers
                ),
                "GET /v2/kubernetes/clusters",
                observed_at,
            ));
        }
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if gated {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} DOKS cluster(s) for VPC and Control Plane Firewall; {failing} failed.",
            inputs.doks_clusters.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 22: `digitalocean-doks-sso-enforced`.
pub(super) fn doks_sso_enforced(inputs: &Inputs, observed_at: DateTime<Utc>) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.doks_error {
        coverage = coverage.and(!inputs.doks_clusters.is_empty(), err.coverage_reason());
        observations.push(obs(
            "doks-error",
            "DOKS clusters listing error",
            err.describe(PERMS_DOKS),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }

    let mut failing = 0_usize;
    let mut not_configured = false;

    for cluster in &inputs.doks_clusters {
        match &cluster.sso {
            Some(sso)
                if sso.enabled
                    && sso.required
                    && !sso.issuer_url.trim().is_empty()
                    && !sso.client_id.trim().is_empty() =>
            {
                observations.push(obs(
                    format!("doks-sso-{}", cluster.id),
                    format!("DOKS {}", cluster.name),
                    format!(
                        "id={}, sso.enabled=true, sso.required=true, issuer={} — PASS.",
                        cluster.id, sso.issuer_url
                    ),
                    "GET /v2/kubernetes/clusters",
                    observed_at,
                ));
            }
            Some(sso) if sso.enabled => {
                failing = failing.saturating_add(1);
                observations.push(obs(
                    format!("doks-sso-{}", cluster.id),
                    format!("DOKS {}", cluster.name),
                    format!(
                        "id={}, sso.enabled=true, sso.required={} — FAIL: OIDC SSO enabled without enforcing sso.required=true.",
                        cluster.id, sso.required
                    ),
                    "GET /v2/kubernetes/clusters",
                    observed_at,
                ));
            }
            _ => {
                not_configured = true;
                coverage = coverage.and(true, CoverageReason::OutOfLicence);
                observations.push(obs(
                    format!("doks-sso-{}", cluster.id),
                    format!("DOKS {}", cluster.name),
                    format!(
                        "id={} — insufficientEvidence: per-cluster OIDC SSO is not enabled (requires external OIDC IdP).",
                        cluster.id
                    ),
                    "GET /v2/kubernetes/clusters",
                    observed_at,
                ));
            }
        }
    }

    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if not_configured {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: DOKS_SSO_ENFORCED,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failing_count: failing,
        observations,
        description: format!(
            "Evaluated {} DOKS cluster(s) for OIDC SSO enforcement; {failing} failed.",
            inputs.doks_clusters.len()
        ),
        blocking_settings: Vec::new(),
    }
}
