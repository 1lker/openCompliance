//! Evaluators for DigitalOcean rules 13–22: Managed Databases and DigitalOcean Kubernetes (DOKS).

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};

use super::{
    DATABASE_TLS_ENFORCED, DATABASE_TRUSTED_SOURCES_RESTRICTED, DOKS_HA_AND_SURGE_UPGRADE,
    Evaluation, Inputs, PERMS_DATABASE, PERMS_DATABASE_HA, PERMS_DOKS, PERMS_DOKS_HA,
    PERMS_DOKS_NET, Parameters, checked_future_cutoff, checked_hours, obs, open_to_internet,
};
use crate::connector_contract::{
    Coverage, CoverageReason, CoverageState, Outcome, RuleIdentity, passed_unless_empty,
};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DbHaModel {
    /// Primary-standby HA: requires `num_nodes >= 2` and `standby_connection` present.
    PrimaryStandby {
        advanced_edition: bool,
        edition_gated: bool,
    },
    /// Consensus / multi-node replica HA: requires `num_nodes >= 3` (no `standby_connection`).
    ConsensusThreeNode { advanced_edition: bool },
}

fn db_ha_model(engine: &str) -> Option<DbHaModel> {
    match engine.trim().to_ascii_lowercase().as_str() {
        "advanced_pg" => Some(DbHaModel::PrimaryStandby {
            advanced_edition: true,
            edition_gated: false,
        }),
        "pg" | "mysql" => Some(DbHaModel::PrimaryStandby {
            advanced_edition: false,
            edition_gated: true,
        }),
        "valkey" | "redis" => Some(DbHaModel::PrimaryStandby {
            advanced_edition: false,
            edition_gated: false,
        }),
        "advanced_mysql" => Some(DbHaModel::ConsensusThreeNode {
            advanced_edition: true,
        }),
        "mongodb" | "kafka" | "opensearch" => Some(DbHaModel::ConsensusThreeNode {
            advanced_edition: false,
        }),
        _ => None,
    }
}

/// Parses leading `major.minor` from Kubernetes / DOKS version slugs (e.g. `"1.32.1-do.0"` -> `(1, 32)`).
fn parse_k8s_minor(version: &str) -> Option<(u32, u32)> {
    let trimmed = version.trim().trim_start_matches(['v', 'V']);
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor))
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

    let mut failures = super::Failures::default();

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
            coverage = coverage.and(true, CoverageReason::NotStated);
            observations.push(obs(
                format!("db-fw-missing-{}", db.id),
                format!("Database {} firewall missing", db.name),
                "Trusted Sources rules were not returned for this cluster.".to_owned(),
                format!("GET /v2/databases/{}/firewall", db.id),
                observed_at,
            ));
            continue;
        };
        let wildcard = open_to_internet(
            rules
                .iter()
                .filter(|r| r.rule_type.trim().eq_ignore_ascii_case("ip_addr"))
                .map(|r| &r.value),
        );
        let non_compliant = rules.is_empty() || wildcard;
        if non_compliant {
            failures.record("database", &db.id, &db.name);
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

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(inputs.databases.len())
    };
    Evaluation {
        rule: DATABASE_TRUSTED_SOURCES_RESTRICTED,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failures,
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

    let mut failures = super::Failures::default();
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
            failures.record("database", &db.id, &db.name);
        }
        if conn_ssl_unknown || cache_ssl_unknown {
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

    failures.incomplete |= undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.databases.len())
    };
    Evaluation {
        rule: DATABASE_TLS_ENFORCED,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failures,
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
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failures: Default::default(),
            observations,
            description: format!("eolWarningDays={warning_days} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let mut failures = super::Failures::default();
    let mut undetermined = false;

    // End of Availability (EOA) removes a version from new cluster creation
    // (`options.<engine>.versions`), while existing clusters continue receiving security patches
    // and support until End of Life (EOL). Prefer EOL as the primary decision; fall back to
    // `options.<engine>.versions` only when no EOL timestamp is available.
    // Source: https://docs.digitalocean.com/products/databases/version-support-policy/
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

        let option_entry = inputs.database_options.iter().find(|opt| {
            (opt.engine.eq_ignore_ascii_case(&engine_lower)
                || opt.engine.eq_ignore_ascii_case(base_engine))
                && opt.version.eq_ignore_ascii_case(&db.version)
        });
        let option_eol = option_entry.and_then(|opt| opt.end_of_life);
        let option_eoa = option_entry.and_then(|opt| opt.end_of_availability);
        let eol = db.version_end_of_life.or(option_eol);
        let eoa = db.version_end_of_availability.or(option_eoa);
        let in_options: Option<bool> = supported_versions.map(|versions| {
            versions
                .iter()
                .any(|v| v.trim().eq_ignore_ascii_case(db.version.trim()))
        });

        let past_or_near_eol = eol.is_some_and(|date| date <= cutoff);
        let unsupported_by_options = if is_v1 {
            in_options == Some(false)
        } else {
            eol.is_none() && in_options == Some(false)
        };
        let version_unconfirmed = eol.is_none() && in_options.is_none();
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
            failures.record("database", &db.id, &db.name);
        }
        if version_unconfirmed {
            undetermined = true;
        }
        let detail = if is_v1 {
            format!(
                "id={}, eol={}, in_supported_options={}, warning_days={}, maintenance_window={} — {}.",
                db.id,
                eol.map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                supported_versions.map_or("unknown", |_| {
                    if unsupported_by_options {
                        "false"
                    } else {
                        "true"
                    }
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
            )
        } else {
            let status_note = if past_or_near_eol {
                "FAIL: engine version past or within EOL window".to_owned()
            } else if unsupported_by_options {
                "FAIL: engine version not listed in supported /v2/databases/options versions"
                    .to_owned()
            } else if !has_maint {
                "FAIL: weekly maintenance window not configured".to_owned()
            } else if version_unconfirmed {
                "insufficientEvidence: neither EOL timestamp nor engine supported versions catalog available"
                    .to_owned()
            } else if let Some(eol_ts) = eol
                && (in_options == Some(false) || eoa.is_some_and(|eoa_ts| eoa_ts <= observed_at))
            {
                format!(
                    "PASS (past EOA for new clusters, supported until EOL {})",
                    eol_ts.to_rfc3339()
                )
            } else {
                "PASS".to_owned()
            };
            format!(
                "id={}, eol={}, eoa={}, in_supported_options={}, warning_days={}, maintenance_window={} — {}.",
                db.id,
                eol.map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                eoa.map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                match in_options {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "unknown",
                },
                warning_days,
                has_maint,
                status_note,
            )
        };
        observations.push(obs(
            format!("db-ver-{}", db.id),
            format!("Database {} ({} {})", db.name, db.engine, db.version),
            detail,
            "GET /v2/databases",
            observed_at,
        ));
    }

    failures.incomplete |= undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.databases.len())
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failures,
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
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failures: Default::default(),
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
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.databases.len(),
            failures: Default::default(),
            observations,
            description: format!("maxBackupAgeHours={max_hours} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let newborn_window = TimeDelta::hours(24);
    let mut failures = super::Failures::default();
    let mut undetermined = false;
    let mut off_cluster_backup_evaluated = 0_usize;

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
                Some(p) if p.eq_ignore_ascii_case("rdb") => {
                    if !is_v1 {
                        observations.push(obs(
                            format!("db-bak-{}", db.id),
                            format!("Database {} ({})", db.name, db.engine),
                            format!(
                                "id={}, persistence=rdb — in-cluster RDB persistence is enabled for crash recovery; DigitalOcean does not provide off-cluster /backups snapshots for Caching/Valkey.",
                                db.id
                            ),
                            format!("GET /v2/databases/{}/config", db.id),
                            observed_at,
                        ));
                        continue;
                    }
                }
                Some(p) if p.eq_ignore_ascii_case("off") => {
                    failures.record("database", &db.id, &db.name);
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
            coverage = coverage.and(true, CoverageReason::NotStated);
            continue;
        };
        off_cluster_backup_evaluated = off_cluster_backup_evaluated.saturating_add(1);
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
                    failures.record("database", &db.id, &db.name);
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
                    failures.record("database", &db.id, &db.name);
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

    if !is_v1 && failures.count == 0 && !undetermined && off_cluster_backup_evaluated == 0 {
        undetermined = true;
        if inputs.databases_error.is_none() {
            let detail = if inputs.databases.is_empty() {
                "No off-cluster backup-capable Managed Database cluster (PostgreSQL, MySQL, MongoDB, or OpenSearch) was found — insufficientEvidence."
                    .to_owned()
            } else {
                "No off-cluster backup-capable Managed Database cluster (PostgreSQL, MySQL, MongoDB, or OpenSearch) was evaluated; in-cluster Valkey/Caching RDB persistence alone does not prove off-cluster backups — insufficientEvidence."
                    .to_owned()
            };
            observations.push(obs(
                "db-bak-no-off-cluster",
                "No off-cluster backup-capable Managed Database evaluated",
                detail,
                "GET /v2/databases",
                observed_at,
            ));
        }
    }

    failures.incomplete |= undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failures,
        observations,
        description: format!(
            "Evaluated {} Managed Database cluster(s) against {max_hours}h backup limit; {failing} non-compliant.",
            inputs.databases.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Whether one of a resource's `tags` is a production tag.
fn has_tag(tags: &[String], production: &BTreeSet<&str>) -> bool {
    tags.iter()
        .any(|tag| production.contains(tag.trim().to_ascii_lowercase().as_str()))
}

/// Rule 17: `digitalocean-database-high-availability`.
pub(super) fn database_high_availability(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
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
    let mut failures = super::Failures::default();
    let mut plan_gated = false;
    let mut undetermined = false;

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
        if is_v1 {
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
            } else if matches!(
                db.engine.trim().to_ascii_lowercase().as_str(),
                "advanced_pg" | "advanced_mysql"
            ) {
                failures.record("database", &db.id, &db.name);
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
            continue;
        }
        match db_ha_model(&db.engine) {
            Some(DbHaModel::PrimaryStandby {
                advanced_edition,
                edition_gated,
            }) => {
                if db.num_nodes >= 2 && db.has_standby_connection {
                    observations.push(obs(
                        format!("db-ha-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, engine={}, num_nodes={}, standby_connection=present — PASS.",
                            db.id, db.engine, db.num_nodes
                        ),
                        "GET /v2/databases",
                        observed_at,
                    ));
                } else if advanced_edition {
                    failures.record("database", &db.id, &db.name);
                    observations.push(obs(
                        format!("db-ha-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, engine={}, num_nodes={}, standby_connection={} — FAIL: HA-capable Advanced Edition cluster requires >= 2 nodes with standby_connection.",
                            db.id, db.engine, db.num_nodes, db.has_standby_connection
                        ),
                        "GET /v2/databases",
                        observed_at,
                    ));
                } else if edition_gated {
                    plan_gated = true;
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    observations.push(obs(
                        format!("db-ha-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, engine={}, num_nodes={}, standby_connection={} — insufficientEvidence (OutOfLicence): standby/HA nodes are a paid add-on and require Advanced Edition on new Standard PG/MySQL clusters.",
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
                            "id={}, engine={}, num_nodes={}, standby_connection={} — insufficientEvidence (OutOfLicence): Valkey/Caching HA requires paid multi-node capacity (>= 2 nodes with standby_connection).",
                            db.id, db.engine, db.num_nodes, db.has_standby_connection
                        ),
                        "GET /v2/databases",
                        observed_at,
                    ));
                }
            }
            Some(DbHaModel::ConsensusThreeNode { advanced_edition }) => {
                if db.num_nodes >= 3 {
                    observations.push(obs(
                        format!("db-ha-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, engine={}, num_nodes={} (>= 3 consensus/replica HA) — PASS.",
                            db.id, db.engine, db.num_nodes
                        ),
                        "GET /v2/databases",
                        observed_at,
                    ));
                } else if advanced_edition {
                    failures.record("database", &db.id, &db.name);
                    observations.push(obs(
                        format!("db-ha-{}", db.id),
                        format!("Database {} ({})", db.name, db.engine),
                        format!(
                            "id={}, engine={}, num_nodes={} — FAIL: HA-capable Advanced MySQL cluster requires a 3-node consensus configuration (>= 3 nodes).",
                            db.id, db.engine, db.num_nodes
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
                            "id={}, engine={}, num_nodes={} — insufficientEvidence (OutOfLicence): {} HA requires paid multi-node capacity (>= 3 nodes).",
                            db.id, db.engine, db.num_nodes, db.engine
                        ),
                        "GET /v2/databases",
                        observed_at,
                    ));
                }
            }
            None => {
                undetermined = true;
                observations.push(obs(
                    format!("db-ha-{}", db.id),
                    format!("Database {} ({})", db.name, db.engine),
                    format!(
                        "id={}, engine={}, num_nodes={} — insufficientEvidence: unrecognized Managed Database engine; HA node minimum undetermined.",
                        db.id, db.engine, db.num_nodes
                    ),
                    "GET /v2/databases",
                    observed_at,
                ));
            }
        }
    }

    // Production was named and none of the clusters is it: a typo or a rebuilt cluster. A tag that
    // marks a DOKS cluster is no typo: production then has no database. A recorded `@1` run keeps
    // the verdict it had.
    let only_doks_is_production = prod_ids.is_empty()
        && prod_projects.is_empty()
        && inputs
            .doks_clusters
            .iter()
            .any(|cluster| has_tag(&cluster.tags, &prod_tags));
    if !is_v1
        && evaluated_count == 0
        && !only_doks_is_production
        && (!inputs.databases.is_empty() || !prod_ids.is_empty())
    {
        undetermined = true;
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
        observations.push(obs(
            "db-ha-scope-unmatched",
            "Production scope matches no database cluster",
            format!(
                "None of the {} Managed Database cluster(s) matches the configured production clusters, projects or tags.",
                inputs.databases.len()
            ),
            "GET /v2/databases",
            observed_at,
        ));
    }

    failures.incomplete |= plan_gated || undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if plan_gated || undetermined {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} production Managed Database cluster(s) for HA; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 18: `digitalocean-database-logsink-and-audit-logging`.
pub(super) fn database_logsink_and_audit_logging(
    rule: RuleIdentity,
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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

    let mut failures = super::Failures::default();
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
        let mut audit_disabled = false;
        let mut no_logsinks = false;
        let mut cluster_insuff_reason: Option<String> = None;

        // 1. Engine-native audit logging (free on PG/OpenSearch)
        match engine_lower.as_str() {
            "pg" | "advanced_pg" => match db.pgaudit_enabled {
                Some(true) => {}
                Some(false) => {
                    audit_disabled = true;
                    cluster_failed = true;
                }
                None => {
                    undetermined = true;
                    cluster_insuff_reason = Some("pgaudit.feature_enabled not returned".to_owned());
                }
            },
            "opensearch" => match db.opensearch_security_audit {
                Some(true) => {}
                Some(false) => {
                    audit_disabled = true;
                    cluster_failed = true;
                }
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

        // 2. Attached logsinks (free GA feature on all Managed Databases)
        let mut rsyslog_insecure = false;
        let mut sink_count = 0_usize;
        if let Some(sinks) = db.logsinks.as_ref() {
            sink_count = sinks.len();
            if sinks.is_empty() {
                if is_v1 {
                    undetermined = true;
                    coverage = coverage.and(true, CoverageReason::OutOfLicence);
                    cluster_insuff_reason.get_or_insert_with(|| {
                        "zero Logsinks configured (paid OpenSearch/external SIEM forwarding not subscribed)"
                            .to_owned()
                    });
                } else {
                    no_logsinks = true;
                    cluster_failed = true;
                }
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
            coverage = coverage.and(true, CoverageReason::NotStated);
        }

        if cluster_failed {
            failures.record("database", &db.id, &db.name);
        }
        let status_note = if cluster_failed {
            if is_v1 {
                "FAIL: audit logging disabled or rsyslog TLS disabled".to_owned()
            } else {
                let mut reasons = Vec::new();
                if audit_disabled {
                    reasons.push("audit logging disabled");
                }
                if no_logsinks {
                    reasons.push("zero Logsinks configured (free GA feature)");
                }
                if rsyslog_insecure {
                    reasons.push("rsyslog TLS disabled");
                }
                format!("FAIL: {}", reasons.join("; "))
            }
        } else if let Some(reason) = cluster_insuff_reason {
            format!("INSUFFICIENT: {reason}")
        } else {
            "PASS".to_owned()
        };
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
                status_note,
            ),
            format!("GET /v2/databases/{}/logsink", db.id),
            observed_at,
        ));
    }

    failures.incomplete |= undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.databases.len())
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.databases.len(),
        failures,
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
    rule: RuleIdentity,
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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

    let supported_v1: BTreeSet<&str> = inputs
        .doks_supported_versions
        .iter()
        .map(String::as_str)
        .collect();
    let supported_slugs: BTreeSet<&str> = inputs
        .doks_supported_versions
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let supported_minors: BTreeSet<(u32, u32)> = inputs
        .doks_supported_versions
        .iter()
        .filter_map(|s| parse_k8s_minor(s))
        .collect();
    let mut failures = super::Failures::default();
    let mut missing_options = false;

    for cluster in &inputs.doks_clusters {
        let version_supported = if is_v1 {
            if supported_v1.is_empty() {
                missing_options = true;
                true
            } else {
                supported_v1.contains(cluster.version.as_str())
            }
        } else if supported_minors.is_empty() {
            missing_options = true;
            true
        } else {
            parse_k8s_minor(&cluster.version).is_some_and(|m| supported_minors.contains(&m))
        };
        let exact_patch_match = supported_slugs.contains(cluster.version.trim());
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
            failures.record("doks", &cluster.id, &cluster.name);
        }
        let detail = if is_v1 {
            format!(
                "id={}, version={}, supported={}, auto_upgrade={}, maintenance_policy={} — {}.",
                cluster.id,
                cluster.version,
                version_supported,
                cluster.auto_upgrade,
                has_maint,
                if non_compliant { "FAIL" } else { "PASS" }
            )
        } else {
            let patch_note = if supported_minors.is_empty() {
                "options_unavailable"
            } else if exact_patch_match {
                "latest_patch"
            } else if version_supported {
                "patch_update_available"
            } else {
                "unsupported_minor"
            };
            format!(
                "id={}, version={}, minor_supported={}, patch_status={}, auto_upgrade={}, maintenance_policy={} — {}.",
                cluster.id,
                cluster.version,
                version_supported,
                patch_note,
                cluster.auto_upgrade,
                has_maint,
                if non_compliant { "FAIL" } else { "PASS" }
            )
        };
        observations.push(obs(
            format!("doks-ver-{}", cluster.id),
            format!("DOKS {}", cluster.name),
            detail,
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }

    failures.incomplete |= missing_options;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_options {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.doks_clusters.len())
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failures,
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
            failures: Default::default(),
            observations,
            description: "No production DOKS scope parameters configured.".to_owned(),
            blocking_settings: vec!["Production DOKS cluster IDs", "Production tags"],
        };
    }

    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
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
            failures.record("doks", &cluster.id, &cluster.name);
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

    // Production was named and none of the clusters is it: a typo or a rebuilt cluster. A tag that
    // marks a database is no typo: production then has no DOKS cluster.
    let only_databases_are_production = prod_ids.is_empty()
        && inputs
            .databases
            .iter()
            .any(|database| has_tag(&database.tags, &prod_tags));
    let scope_unmatched = evaluated_count == 0
        && !only_databases_are_production
        && (!inputs.doks_clusters.is_empty() || !prod_ids.is_empty());
    if scope_unmatched {
        coverage = coverage.and(true, CoverageReason::UnconfirmedRoster);
        observations.push(obs(
            "doks-ha-scope-unmatched",
            "Production scope matches no cluster",
            format!(
                "None of the {} DOKS cluster(s) matches the configured production clusters or tags.",
                inputs.doks_clusters.len()
            ),
            "GET /v2/kubernetes/clusters",
            observed_at,
        ));
    }

    failures.incomplete |= ha_unsubscribed || scope_unmatched;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if ha_unsubscribed || scope_unmatched {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: DOKS_HA_AND_SURGE_UPGRADE,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} production DOKS cluster(s) for HA and surge upgrades; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 21: `digitalocean-doks-network-isolation-and-control-plane-firewall`.
pub(super) fn doks_network_isolation_and_cpf(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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
    let mut failures = super::Failures::default();
    let mut gated = false;

    for cluster in &inputs.doks_clusters {
        let has_vpc = cluster
            .vpc_uuid
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let cpf_wildcard = cluster
            .control_plane_firewall
            .as_ref()
            .is_some_and(|cpf| cpf.enabled && open_to_internet(&cpf.allowed_addresses));
        let cpf_active_and_restricted = cluster
            .control_plane_firewall
            .as_ref()
            .is_some_and(|cpf| cpf.enabled && !cpf_wildcard);

        if !has_vpc || cpf_wildcard {
            failures.record("doks", &cluster.id, &cluster.name);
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
            if is_v1 {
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
            } else {
                failures.record("doks", &cluster.id, &cluster.name);
                observations.push(obs(
                    format!("doks-net-{}", cluster.id),
                    format!("DOKS {}", cluster.name),
                    format!(
                        "id={}, vpc_uuid={:?}, isolated_workers={} — FAIL: DOKS Control Plane Firewall (free GA) is disabled or not configured.",
                        cluster.id, cluster.vpc_uuid, cluster.isolated_workers
                    ),
                    "GET /v2/kubernetes/clusters",
                    observed_at,
                ));
            }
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

    failures.incomplete |= gated;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if gated {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.doks_clusters.len())
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failures,
        observations,
        description: format!(
            "Evaluated {} DOKS cluster(s) for VPC and Control Plane Firewall; {failing} failed.",
            inputs.doks_clusters.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 22: `digitalocean-doks-sso-enforced`.
pub(super) fn doks_sso_enforced(
    rule: RuleIdentity,
    inputs: &Inputs,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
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

    let mut failures = super::Failures::default();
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
                failures.record("doks", &cluster.id, &cluster.name);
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
                if is_v1 {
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
                } else {
                    failures.record("doks", &cluster.id, &cluster.name);
                    observations.push(obs(
                        format!("doks-sso-{}", cluster.id),
                        format!("DOKS {}", cluster.name),
                        format!(
                            "id={} — FAIL: DOKS OIDC SSO (free GA) is not enabled.",
                            cluster.id
                        ),
                        "GET /v2/kubernetes/clusters",
                        observed_at,
                    ));
                }
            }
        }
    }

    failures.incomplete |= not_configured;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if not_configured {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.doks_clusters.len())
    };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count: inputs.doks_clusters.len(),
        failures,
        observations,
        description: format!(
            "Evaluated {} DOKS cluster(s) for OIDC SSO enforcement; {failing} failed.",
            inputs.doks_clusters.len()
        ),
        blocking_settings: Vec::new(),
    }
}
