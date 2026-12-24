//! Evaluators for DigitalOcean rules 23–32: TLS certificates, Spaces CDN TLS, App Platform TLS &
//! threat control, Droplet backups, Volume snapshots, Monitoring alerts, App Platform encrypted
//! secrets, Secrets Manager rotation hygiene, and CSPM scan & findings.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use super::{
    APP_PLATFORM_SECRETS_ENCRYPTED, APP_PLATFORM_TLS_AND_THREAT_CONTROL, CDN_CUSTOM_DOMAIN_TLS,
    CERTIFICATES_VALID_AND_NOT_EXPIRING, CSPM_RECENT_SCAN_COMPLETED, DOKS_WORKER_TAG, Evaluation,
    Inputs, PERMS_APPS, PERMS_CDN_TLS, PERMS_CERTIFICATES, PERMS_DROPLET_BACKUPS,
    PERMS_MONITORING_ALERTS, PERMS_SECURITY, PERMS_VOLUME_SNAPSHOTS, Parameters,
    SECRETS_MANAGER_ROTATION_HYGIENE, VOLUME_SNAPSHOTS_RECENT, checked_days, checked_future_cutoff,
    obs,
};
use crate::connector_contract::{
    Coverage, CoverageReason, CoverageState, Outcome, RuleIdentity, passed_unless_empty,
};

/// Rule 23: `digitalocean-certificates-valid-and-not-expiring`.
pub(super) fn certificates_valid_and_not_expiring(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.certificates_error {
        coverage = coverage.and(!inputs.certificates.is_empty(), err.coverage_reason());
        observations.push(obs(
            "certs-error",
            "Certificates listing error",
            err.describe(PERMS_CERTIFICATES),
            "GET /v2/certificates",
            observed_at,
        ));
    }

    let Some(min_days) = params.min_certificate_validity_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-min-cert-validity-days",
            "Missing parameter: minCertificateValidityDays",
            "Configure minCertificateValidityDays to evaluate TLS certificate validity windows."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CERTIFICATES_VALID_AND_NOT_EXPIRING,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.certificates.len(),
            failures: Default::default(),
            observations,
            description: "minCertificateValidityDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Minimum certificate validity"],
        };
    };

    let exempt: BTreeSet<&str> = params
        .exempt_certificate_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let Some(cutoff) = checked_future_cutoff(observed_at, min_days) else {
        observations.push(obs(
            "param-min-cert-validity-days",
            "Out-of-range parameter: minCertificateValidityDays",
            format!(
                "minCertificateValidityDays={min_days} exceeds representable calendar date range."
            ),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CERTIFICATES_VALID_AND_NOT_EXPIRING,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.certificates.len(),
            failures: Default::default(),
            observations,
            description: format!(
                "minCertificateValidityDays={min_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut pending = false;

    for cert in &inputs.certificates {
        if exempt.contains(cert.id.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let state = cert.state.trim().to_ascii_lowercase();
        let expired_or_soon = cert.not_after.is_some_and(|exp| exp <= cutoff);
        if state == "error" || expired_or_soon {
            failures.record("certificate", &cert.id, &cert.name);
            observations.push(obs(
                format!("cert-{}", cert.id),
                format!("Certificate {}", cert.name),
                format!(
                    "id={}, type={}, state={}, not_after={} — FAIL: errored, expired, or expiring within {min_days}d.",
                    cert.id,
                    cert.cert_type,
                    cert.state,
                    cert.not_after
                        .map_or_else(|| "none".to_owned(), |d| d.to_rfc3339())
                ),
                "GET /v2/certificates",
                observed_at,
            ));
        } else if state == "verified"
            && let Some(not_after) = cert.not_after
        {
            observations.push(obs(
                format!("cert-{}", cert.id),
                format!("Certificate {}", cert.name),
                format!(
                    "id={}, type={}, state=verified, not_after={} — PASS.",
                    cert.id,
                    cert.cert_type,
                    not_after.to_rfc3339()
                ),
                "GET /v2/certificates",
                observed_at,
            ));
        } else {
            pending = true;
            observations.push(obs(
                format!("cert-{}", cert.id),
                format!("Certificate {}", cert.name),
                format!(
                    "id={}, type={}, state={}, not_after={:?} — pending or missing expiry.",
                    cert.id, cert.cert_type, cert.state, cert.not_after
                ),
                "GET /v2/certificates",
                observed_at,
            ));
        }
    }

    failures.incomplete |= pending;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if pending {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: CERTIFICATES_VALID_AND_NOT_EXPIRING,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} TLS certificate(s) against {min_days}d validity window; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 24: `digitalocean-cdn-custom-domain-tls`.
pub(super) fn cdn_custom_domain_tls(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.cdn_endpoints.is_empty() || !inputs.certificates.is_empty();
    if let Some(err) = inputs.cdn_endpoints_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "cdn-error",
            "CDN endpoints listing error",
            err.describe(PERMS_CDN_TLS),
            "GET /v2/cdn/endpoints",
            observed_at,
        ));
    }
    if let Some(err) = inputs.certificates_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "certs-error",
            "Certificates listing error",
            err.describe(PERMS_CDN_TLS),
            "GET /v2/certificates",
            observed_at,
        ));
    }

    let Some(min_days) = params.min_certificate_validity_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-min-cert-validity-days",
            "Missing parameter: minCertificateValidityDays",
            "Configure minCertificateValidityDays to validate Spaces CDN custom-domain certificates."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CDN_CUSTOM_DOMAIN_TLS,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "minCertificateValidityDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Minimum certificate validity"],
        };
    };

    let certs_by_id: BTreeMap<&str, &super::Certificate> = inputs
        .certificates
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let Some(cutoff) = checked_future_cutoff(observed_at, min_days) else {
        observations.push(obs(
            "param-min-cert-validity-days",
            "Out-of-range parameter: minCertificateValidityDays",
            format!(
                "minCertificateValidityDays={min_days} exceeds representable calendar date range."
            ),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CDN_CUSTOM_DOMAIN_TLS,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: format!(
                "minCertificateValidityDays={min_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut pending = false;

    for ep in &inputs.cdn_endpoints {
        let Some(domain) = ep
            .custom_domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        else {
            continue;
        };
        evaluated_count = evaluated_count.saturating_add(1);
        let Some(cert_id) = ep
            .certificate_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            failures.record("cdn-endpoint", &ep.id, domain);
            observations.push(obs(
                format!("cdn-{}", ep.id),
                format!("CDN custom domain {domain}"),
                format!(
                    "id={}, custom_domain={domain}, certificate_id=none — FAIL: no TLS certificate attached.",
                    ep.id
                ),
                "GET /v2/cdn/endpoints",
                observed_at,
            ));
            continue;
        };
        match certs_by_id.get(cert_id) {
            None => {
                if inputs.certificates_error.is_none() {
                    failures.record("cdn-endpoint", &ep.id, domain);
                }
                observations.push(obs(
                    format!("cdn-{}", ep.id),
                    format!("CDN custom domain {domain}"),
                    format!(
                        "id={}, custom_domain={domain}, certificate_id={cert_id} — FAIL: referenced certificate not found.",
                        ep.id
                    ),
                    "GET /v2/cdn/endpoints",
                    observed_at,
                ));
            }
            Some(cert) => {
                let state = cert.state.trim().to_ascii_lowercase();
                let expired_or_soon = cert.not_after.is_some_and(|exp| exp <= cutoff);
                if state == "error" || expired_or_soon {
                    failures.record("cdn-endpoint", &ep.id, domain);
                    observations.push(obs(
                        format!("cdn-{}", ep.id),
                        format!("CDN custom domain {domain}"),
                        format!(
                            "id={}, certificate_id={cert_id}, state={}, not_after={:?} — FAIL: certificate errored or expiring within {min_days}d.",
                            ep.id, cert.state, cert.not_after
                        ),
                        "GET /v2/cdn/endpoints",
                        observed_at,
                    ));
                } else if state == "verified"
                    && let Some(not_after) = cert.not_after
                {
                    observations.push(obs(
                        format!("cdn-{}", ep.id),
                        format!("CDN custom domain {domain}"),
                        format!(
                            "id={}, certificate_id={cert_id}, state=verified, not_after={} — PASS.",
                            ep.id,
                            not_after.to_rfc3339()
                        ),
                        "GET /v2/cdn/endpoints",
                        observed_at,
                    ));
                } else {
                    pending = true;
                    observations.push(obs(
                        format!("cdn-{}", ep.id),
                        format!("CDN custom domain {domain}"),
                        format!(
                            "id={}, certificate_id={cert_id}, state={} — pending verification.",
                            ep.id, cert.state
                        ),
                        "GET /v2/cdn/endpoints",
                        observed_at,
                    ));
                }
            }
        }
    }

    failures.incomplete |= pending;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if pending {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: CDN_CUSTOM_DOMAIN_TLS,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} Spaces CDN custom domain(s); {failing} non-compliant."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 25: `digitalocean-app-platform-tls-and-threat-control`.
pub(super) fn app_platform_tls_and_threat_control(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), err.coverage_reason());
        observations.push(obs(
            "apps-error",
            "App Platform listing error",
            err.describe(PERMS_APPS),
            "GET /v2/apps",
            observed_at,
        ));
    }

    let Some(min_days) = params.min_certificate_validity_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-min-cert-validity-days",
            "Missing parameter: minCertificateValidityDays",
            "Configure minCertificateValidityDays to evaluate App Platform domain TLS certificates."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: APP_PLATFORM_TLS_AND_THREAT_CONTROL,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.apps.len(),
            failures: Default::default(),
            observations,
            description: "minCertificateValidityDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Minimum certificate validity"],
        };
    };

    let require_tc = params.require_enhanced_threat_control.unwrap_or(false);
    let Some(cutoff) = checked_future_cutoff(observed_at, min_days) else {
        observations.push(obs(
            "param-min-cert-validity-days",
            "Out-of-range parameter: minCertificateValidityDays",
            format!(
                "minCertificateValidityDays={min_days} exceeds representable calendar date range."
            ),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: APP_PLATFORM_TLS_AND_THREAT_CONTROL,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.apps.len(),
            failures: Default::default(),
            observations,
            description: format!(
                "minCertificateValidityDays={min_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut failures = super::Failures::default();
    let mut pending = false;

    // Enhanced Threat Control on DigitalOcean App Platform applies only to apps with custom
    // domains (not worker-only apps or default `.ondigitalocean.app` hostnames).
    // Source: https://docs.digitalocean.com/products/app-platform/how-to/manage-domains/
    for app in &inputs.apps {
        let mut app_issues = Vec::new();
        let has_custom_domain = app.domains.iter().any(|d| {
            let host = d.domain.trim().to_ascii_lowercase();
            !host.is_empty()
                && !host.ends_with(".ondigitalocean.app")
                && !d.domain_type.trim().eq_ignore_ascii_case("DEFAULT")
        });
        if require_tc && has_custom_domain && !app.enhanced_threat_control_enabled {
            app_issues.push("enhanced_threat_control_enabled=false".to_owned());
        }
        for domain in &app.domains {
            let phase = domain.phase.trim().to_ascii_uppercase();
            if phase == "ERROR" {
                app_issues.push(format!("domain {} phase=ERROR", domain.domain));
            } else if phase != "ACTIVE" {
                pending = true;
            }
            if let Some(tls) = domain
                .minimum_tls_version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                && !matches!(tls, "1.2" | "1.3")
            {
                app_issues.push(format!(
                    "domain {} minimum_tls_version={tls} (< 1.2)",
                    domain.domain
                ));
            }
            match domain.certificate_expires_at {
                Some(exp) if exp <= cutoff => {
                    app_issues.push(format!(
                        "domain {} cert expires {} (within {min_days}d)",
                        domain.domain,
                        exp.to_rfc3339()
                    ));
                }
                None if phase == "ACTIVE" => {
                    pending = true;
                }
                _ => {}
            }
        }
        if !app_issues.is_empty() {
            failures.record("app", &app.id, &app.name);
        }
        observations.push(obs(
            format!("app-tls-{}", app.id),
            format!("App {}", app.name),
            format!(
                "id={}, domains={}, enhanced_threat_control={} — {}.",
                app.id,
                app.domains.len(),
                app.enhanced_threat_control_enabled,
                if app_issues.is_empty() {
                    "PASS".to_owned()
                } else {
                    format!("FAIL: {}", app_issues.join("; "))
                }
            ),
            "GET /v2/apps",
            observed_at,
        ));
    }

    failures.incomplete |= pending;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if pending {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.apps.len())
    };
    Evaluation {
        rule: APP_PLATFORM_TLS_AND_THREAT_CONTROL,
        coverage,
        evaluated,
        evaluated_count: inputs.apps.len(),
        failures,
        observations,
        description: format!(
            "Evaluated {} App Platform app(s) for TLS and threat control; {failing} failed.",
            inputs.apps.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 26: `digitalocean-droplet-backups-enabled`.
pub(super) fn droplet_backups_enabled(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.droplets.is_empty() || !inputs.droplet_backup_policies.is_empty();
    for (key, source, err) in [
        ("droplets-error", "GET /v2/droplets", inputs.droplets_error),
        (
            "droplet-policies-error",
            "GET /v2/droplets/backups/policies",
            inputs.droplet_backup_policies_error,
        ),
        (
            "droplet-backups-error",
            "GET /v2/droplets/{id}/backups",
            inputs.droplet_backups_error,
        ),
    ] {
        if let Some(err) = err {
            coverage = coverage.and(observed_any, err.coverage_reason());
            observations.push(obs(
                key,
                "Droplet backups read error",
                err.describe(PERMS_DROPLET_BACKUPS),
                source,
                observed_at,
            ));
        }
    }

    let Some(max_days) = params.max_droplet_backup_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-droplet-backup-age-days",
            "Missing parameter: maxDropletBackupAgeDays",
            "Configure maxDropletBackupAgeDays to evaluate Droplet backup freshness.".to_owned(),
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
            description: "maxDropletBackupAgeDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum Droplet backup age"],
        };
    };

    let exempt_ids: BTreeSet<u64> = params
        .exempt_droplet_ids
        .iter()
        .flatten()
        .copied()
        .collect();
    let exempt_tags: BTreeSet<&str> = params
        .exempt_droplet_tags
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let policies: BTreeMap<u64, &super::DropletBackupPolicy> = inputs
        .droplet_backup_policies
        .iter()
        .map(|p| (p.droplet_id, p))
        .collect();
    let Some(limit) = checked_days(observed_at, max_days) else {
        observations.push(obs(
            "param-max-droplet-backup-age-days",
            "Out-of-range parameter: maxDropletBackupAgeDays",
            format!("maxDropletBackupAgeDays={max_days} exceeds representable calendar duration."),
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
            description: format!(
                "maxDropletBackupAgeDays={max_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();

    for droplet in &inputs.droplets {
        if !droplet.status.eq_ignore_ascii_case("active") {
            continue;
        }
        let is_worker = droplet
            .tags
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(DOKS_WORKER_TAG));
        let is_exempt = is_worker
            || exempt_ids.contains(&droplet.id)
            || droplet
                .tags
                .iter()
                .any(|t| exempt_tags.contains(t.trim().to_ascii_lowercase().as_str()));
        if is_exempt {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let policy_enabled = policies.get(&droplet.id).map_or_else(
            || {
                droplet
                    .features
                    .iter()
                    .any(|f| f.trim().eq_ignore_ascii_case("backups"))
            },
            |p| p.backup_enabled,
        );
        let newly_created = droplet
            .created_at
            .is_some_and(|c| observed_at.signed_duration_since(c) <= limit);
        let recent_backup = droplet
            .latest_backup_at
            .is_some_and(|ts| observed_at.signed_duration_since(ts) <= limit);

        let ok = policy_enabled && (recent_backup || newly_created);
        if !ok {
            failures.record("droplet", &droplet.id.to_string(), &droplet.name);
        }
        observations.push(obs(
            format!("droplet-bak-{}", droplet.id),
            format!("Droplet {}", droplet.name),
            format!(
                "id={}, backup_enabled={}, latest_backup={}, newly_created={} — {}.",
                droplet.id,
                policy_enabled,
                droplet
                    .latest_backup_at
                    .map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                newly_created,
                if !policy_enabled {
                    "FAIL: automated backups disabled"
                } else if ok {
                    "PASS"
                } else {
                    "FAIL: no backup within maxDropletBackupAgeDays"
                }
            ),
            "GET /v2/droplets/backups/policies",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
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
            "Evaluated {evaluated_count} stateful Droplet(s) against {max_days}d backup window; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 27: `digitalocean-volume-snapshots-recent`.
pub(super) fn volume_snapshots_recent(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.volumes.is_empty() || !inputs.volume_snapshots.is_empty();
    if let Some(err) = inputs.volumes_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "volumes-error",
            "Volumes listing error",
            err.describe(PERMS_VOLUME_SNAPSHOTS),
            "GET /v2/volumes",
            observed_at,
        ));
    }
    if let Some(err) = inputs.volume_snapshots_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "volume-snapshots-error",
            "Volume snapshots listing error",
            err.describe(PERMS_VOLUME_SNAPSHOTS),
            "GET /v2/snapshots?resource_type=volume",
            observed_at,
        ));
    }

    let Some(max_days) = params.max_volume_snapshot_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-vol-snap-age-days",
            "Missing parameter: maxVolumeSnapshotAgeDays",
            "Configure maxVolumeSnapshotAgeDays to evaluate Block Storage Volume snapshots."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: VOLUME_SNAPSHOTS_RECENT,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.volumes.len(),
            failures: Default::default(),
            observations,
            description: "maxVolumeSnapshotAgeDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum volume snapshot age"],
        };
    };

    let exempt_ids: BTreeSet<&str> = params
        .exempt_volume_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let exempt_tags: BTreeSet<&str> = params
        .exempt_volume_tags
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut newest_by_vol: BTreeMap<&str, DateTime<Utc>> = BTreeMap::new();
    for snap in &inputs.volume_snapshots {
        newest_by_vol
            .entry(snap.resource_id.as_str())
            .and_modify(|ts| {
                if snap.created_at > *ts {
                    *ts = snap.created_at;
                }
            })
            .or_insert(snap.created_at);
    }

    let Some(limit) = checked_days(observed_at, max_days) else {
        observations.push(obs(
            "param-max-vol-snap-age-days",
            "Out-of-range parameter: maxVolumeSnapshotAgeDays",
            format!("maxVolumeSnapshotAgeDays={max_days} exceeds representable calendar duration."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: VOLUME_SNAPSHOTS_RECENT,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.volumes.len(),
            failures: Default::default(),
            observations,
            description: format!(
                "maxVolumeSnapshotAgeDays={max_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();

    for vol in &inputs.volumes {
        let is_exempt = exempt_ids.contains(vol.id.trim().to_ascii_lowercase().as_str())
            || vol
                .tags
                .iter()
                .any(|t| exempt_tags.contains(t.trim().to_ascii_lowercase().as_str()));
        if is_exempt {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let newest = newest_by_vol.get(vol.id.as_str()).copied();
        let ok = newest.is_some_and(|ts| observed_at.signed_duration_since(ts) <= limit);
        if !ok {
            failures.record("volume", &vol.id, &vol.name);
        }
        observations.push(obs(
            format!("vol-{}", vol.id),
            format!("Volume {}", vol.name),
            format!(
                "id={}, region={}, size_gb={}, newest_snapshot={} — {}.",
                vol.id,
                vol.region,
                vol.size_gigabytes,
                newest.map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                if ok {
                    "PASS"
                } else {
                    "FAIL: no snapshot within maxVolumeSnapshotAgeDays"
                }
            ),
            "GET /v2/volumes",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: VOLUME_SNAPSHOTS_RECENT,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} Block Storage Volume(s) against {max_days}d snapshot limit; {failing} failed."
        ),
        blocking_settings: Vec::new(),
    }
}

fn is_classic_droplet_alert_type(alert_type: &str) -> bool {
    alert_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("v1/insights/droplet/")
}

fn is_classic_database_alert_type(alert_type: &str) -> bool {
    alert_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("v1/dbaas/")
}

fn is_insights_droplet_metric(metric: &str) -> bool {
    metric
        .trim()
        .to_ascii_lowercase()
        .starts_with("do.droplets.")
}

fn is_insights_database_metric(metric: &str) -> bool {
    metric
        .trim()
        .to_ascii_lowercase()
        .starts_with("do.databases.")
}

/// Rule 28: `digitalocean-monitoring-alert-policies-active`.
pub(super) fn monitoring_alert_policies_active(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.monitoring_alerts.is_empty()
        || !inputs.droplets.is_empty()
        || !inputs.databases.is_empty();
    for (key, source, err) in [
        (
            "monitoring-alerts-error",
            "GET /v2/monitoring/alerts",
            inputs.monitoring_alerts_error,
        ),
        ("droplets-error", "GET /v2/droplets", inputs.droplets_error),
        (
            "databases-error",
            "GET /v2/databases",
            inputs.databases_error,
        ),
    ] {
        if let Some(err) = err {
            coverage = coverage.and(observed_any, err.coverage_reason());
            observations.push(obs(
                key,
                "Monitoring alerts read error",
                err.describe(PERMS_MONITORING_ALERTS),
                source,
                observed_at,
            ));
        }
    }
    if let Some(err) = inputs.insights_alert_rules_error {
        observations.push(obs(
            "insights-alert-rules-note",
            "Optional Insights alert rules note",
            format!(
                "Optional /v2/insights/alert-rules was not read ({err:?}); evaluating classic /v2/monitoring/alerts."
            ),
            "GET /v2/insights/alert-rules",
            observed_at,
        ));
    }

    if inputs.monitoring_alerts_error.is_some() {
        return Evaluation {
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "Monitoring alert policies could not be read; grant monitoring:read."
                .to_owned(),
            blocking_settings: Vec::new(),
        };
    }

    let active_classic: Vec<&super::MonitoringAlertPolicy> = inputs
        .monitoring_alerts
        .iter()
        .filter(|p| p.enabled && p.has_notification_target)
        .collect();
    let active_insights: Vec<&super::InsightsAlertRule> = inputs
        .insights_alert_rules
        .iter()
        .filter(|r| {
            r.status.eq_ignore_ascii_case("ALERT_RULE_STATUS_ACTIVE") && r.has_notification_channel
        })
        .collect();

    let exempt: BTreeSet<&str> = params
        .exempt_resource_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();

    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();

    // Check required alert types when configured
    if let Some(req_types) = params.required_alert_types.as_deref() {
        for req in req_types {
            let found = active_classic
                .iter()
                .any(|p| p.alert_type.trim().eq_ignore_ascii_case(req))
                || active_insights
                    .iter()
                    .any(|r| r.alert_type.trim().eq_ignore_ascii_case(req));
            if !found {
                failures.unnamed();
                observations.push(obs(
                    format!("missing-alert-type-{req}"),
                    format!("Required alert type {req}"),
                    format!(
                        "No enabled Monitoring or Insights alert policy with notification target matches required type '{req}' — FAIL."
                    ),
                    "GET /v2/monitoring/alerts",
                    observed_at,
                ));
            }
        }
    }

    for droplet in &inputs.droplets {
        if !droplet.status.eq_ignore_ascii_case("active") {
            continue;
        }
        let id_str = droplet.id.to_string();
        if exempt.contains(id_str.as_str()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let droplet_tags: BTreeSet<String> = droplet
            .tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let has_agent = droplet
            .features
            .iter()
            .any(|f| f.trim().eq_ignore_ascii_case("monitoring"));
        let urn = format!("do:droplet:{id_str}");

        let classic_covers = has_agent
            && active_classic.iter().any(|p| {
                if is_v1 {
                    p.entities.iter().any(|e| e == &id_str)
                        || p.tags
                            .iter()
                            .any(|t| droplet_tags.contains(&t.trim().to_ascii_lowercase()))
                        || (p.entities.is_empty()
                            && p.tags.is_empty()
                            && !p.alert_type.to_ascii_lowercase().contains("dbaas"))
                } else {
                    is_classic_droplet_alert_type(&p.alert_type)
                        && (p.entities.iter().any(|e| e == &id_str)
                            || p.tags
                                .iter()
                                .any(|t| droplet_tags.contains(&t.trim().to_ascii_lowercase()))
                            || (p.entities.is_empty() && p.tags.is_empty()))
                }
            });
        let insights_covers = if is_v1 {
            active_insights.iter().any(|r| {
                (r.resource_urns.is_empty() && r.tags.is_empty())
                    || r.resource_urns.iter().any(|u| u.eq_ignore_ascii_case(&urn))
                    || r.tags
                        .iter()
                        .any(|t| droplet_tags.contains(&t.trim().to_ascii_lowercase()))
            })
        } else {
            has_agent
                && active_insights.iter().any(|r| {
                    is_insights_droplet_metric(&r.alert_type)
                        && ((r.resource_urns.is_empty() && r.tags.is_empty())
                            || r.resource_urns.iter().any(|u| u.eq_ignore_ascii_case(&urn))
                            || r.tags
                                .iter()
                                .any(|t| droplet_tags.contains(&t.trim().to_ascii_lowercase())))
                })
        };

        let covered = classic_covers || insights_covers;
        if !covered {
            failures.record("droplet", &droplet.id.to_string(), &droplet.name);
        }
        observations.push(obs(
            format!("alert-droplet-{}", droplet.id),
            format!("Alerting: Droplet {}", droplet.name),
            format!(
                "id={}, monitoring_feature={}, classic_covered={}, insights_covered={} — {}.",
                droplet.id,
                has_agent,
                classic_covers,
                insights_covers,
                if covered {
                    "PASS"
                } else {
                    "FAIL: uncovered active Droplet"
                }
            ),
            "GET /v2/monitoring/alerts",
            observed_at,
        ));
    }

    for db in &inputs.databases {
        let id_lower = db.id.trim().to_ascii_lowercase();
        if exempt.contains(id_lower.as_str()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let db_tags: BTreeSet<String> = db
            .tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let urn = format!("do:dbaas:{}", db.id);

        let classic_covers = active_classic.iter().any(|p| {
            if is_v1 {
                p.entities.iter().any(|e| e.eq_ignore_ascii_case(&db.id))
                    || p.tags
                        .iter()
                        .any(|t| db_tags.contains(&t.trim().to_ascii_lowercase()))
                    || (p.entities.is_empty()
                        && p.tags.is_empty()
                        && p.alert_type.to_ascii_lowercase().contains("dbaas"))
            } else {
                is_classic_database_alert_type(&p.alert_type)
                    && (p.entities.iter().any(|e| e.eq_ignore_ascii_case(&db.id))
                        || p.tags
                            .iter()
                            .any(|t| db_tags.contains(&t.trim().to_ascii_lowercase()))
                        || (p.entities.is_empty() && p.tags.is_empty()))
            }
        });
        let insights_covers = active_insights.iter().any(|r| {
            if is_v1 {
                (r.resource_urns.is_empty() && r.tags.is_empty())
                    || r.resource_urns.iter().any(|u| u.eq_ignore_ascii_case(&urn))
                    || r.tags
                        .iter()
                        .any(|t| db_tags.contains(&t.trim().to_ascii_lowercase()))
            } else {
                is_insights_database_metric(&r.alert_type)
                    && ((r.resource_urns.is_empty() && r.tags.is_empty())
                        || r.resource_urns.iter().any(|u| u.eq_ignore_ascii_case(&urn))
                        || r.tags
                            .iter()
                            .any(|t| db_tags.contains(&t.trim().to_ascii_lowercase())))
            }
        });

        let covered = classic_covers || insights_covers;
        if !covered {
            failures.record("database", &db.id, &db.name);
        }
        observations.push(obs(
            format!("alert-db-{}", db.id),
            format!("Alerting: Database {}", db.name),
            format!(
                "id={}, classic_covered={}, insights_covered={} — {}.",
                db.id,
                classic_covers,
                insights_covers,
                if covered {
                    "PASS"
                } else {
                    "FAIL: uncovered Managed Database"
                }
            ),
            "GET /v2/monitoring/alerts",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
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
            "Evaluated {evaluated_count} active Droplet/Database resource(s) against {} classic and {} Insights alert policies; {failing} uncovered.",
            active_classic.len(),
            active_insights.len()
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 29: `digitalocean-app-platform-secrets-encrypted`.
/// NEVER reads, stores, or outputs `envs[].value` — only key/scope/type metadata.
pub(super) fn app_platform_secrets_encrypted(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.apps_error {
        coverage = coverage.and(!inputs.apps.is_empty(), err.coverage_reason());
        observations.push(obs(
            "apps-error",
            "App Platform listing error",
            err.describe(PERMS_APPS),
            "GET /v2/apps",
            observed_at,
        ));
    }

    let Some(patterns) = params
        .secret_key_patterns
        .as_deref()
        .filter(|p| !p.is_empty())
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-secret-key-patterns",
            "Missing parameter: secretKeyPatterns",
            "Configure secretKeyPatterns (e.g., SECRET, PASSWORD, TOKEN, API_KEY) to detect plaintext App Platform secrets."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: APP_PLATFORM_SECRETS_ENCRYPTED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "secretKeyPatterns parameter is not configured.".to_owned(),
            blocking_settings: vec!["Secret key patterns"],
        };
    };

    let exempt: BTreeSet<&str> = params
        .exempt_env_keys
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();

    for app in &inputs.apps {
        for env in &app.env_vars {
            let key_lower = env.key.trim().to_ascii_lowercase();
            let matches_pattern = patterns.iter().any(|pat| key_lower.contains(pat));
            if !matches_pattern {
                continue;
            }
            let by_name = format!(
                "{}:{}:{}",
                app.name.trim().to_ascii_lowercase(),
                env.component_name.trim().to_ascii_lowercase(),
                key_lower
            );
            let by_id = format!(
                "{}:{}:{}",
                app.id.trim().to_ascii_lowercase(),
                env.component_name.trim().to_ascii_lowercase(),
                key_lower
            );
            if exempt.contains(by_name.as_str()) || exempt.contains(by_id.as_str()) {
                continue;
            }
            evaluated_count = evaluated_count.saturating_add(1);
            let is_secret = env.env_type.trim().eq_ignore_ascii_case("SECRET");
            if !is_secret {
                failures.record("app", &app.id, &app.name);
            }
            observations.push(obs(
                format!("app-env-{}-{}-{}", app.id, env.component_name, env.key),
                format!("App {} env {}", app.name, env.key),
                format!(
                    "app_id={}, component={}, key={}, scope={}, type={} — {} (values never read or recorded).",
                    app.id,
                    env.component_name,
                    env.key,
                    env.scope,
                    if env.env_type.trim().is_empty() {
                        "GENERAL"
                    } else {
                        env.env_type.trim()
                    },
                    if is_secret {
                        "PASS: encrypted SECRET"
                    } else {
                        "FAIL: stored as plaintext GENERAL"
                    }
                ),
                "GET /v2/apps",
                observed_at,
            ));
        }
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(inputs.apps.len())
    };
    Evaluation {
        rule: APP_PLATFORM_SECRETS_ENCRYPTED,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} sensitive App Platform env var(s) (metadata only); {failing} stored as plaintext GENERAL."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 30: `digitalocean-secrets-manager-rotation-hygiene`.
/// Uses ONLY `GET /v2/security/secrets` (`security:read`) metadata — NEVER `secret:read`.
pub(super) fn secrets_manager_rotation_hygiene(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.secrets_error {
        coverage = coverage.and(!inputs.secrets_metadata.is_empty(), err.coverage_reason());
        observations.push(obs(
            "secrets-manager-error",
            "Secrets Manager metadata read status",
            err.describe(PERMS_SECURITY),
            "GET /v2/security/secrets",
            observed_at,
        ));
    }

    let Some(max_days) = params.max_secret_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-secret-age-days",
            "Missing parameter: maxSecretAgeDays",
            "Configure maxSecretAgeDays to evaluate DigitalOcean Secrets Manager rotation hygiene."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: SECRETS_MANAGER_ROTATION_HYGIENE,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "maxSecretAgeDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum secret age"],
        };
    };

    if !inputs.secrets_unavailable_regions.is_empty() {
        coverage = coverage.and(
            !inputs.secrets_metadata.is_empty(),
            CoverageReason::SourceUnavailable,
        );
        observations.push(obs(
            "secrets-unavailable-regions",
            "Secrets Manager unavailable regions",
            format!(
                "DigitalOcean reported unavailable_regions=[{}]; secret inventory is incomplete.",
                inputs.secrets_unavailable_regions.join(", ")
            ),
            "GET /v2/security/secrets",
            observed_at,
        ));
    }

    let exempt: BTreeSet<&str> = params
        .exempt_secret_names
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let active: Vec<&super::SecretMetadata> = inputs
        .secrets_metadata
        .iter()
        .filter(|s| s.delete_requested_at.is_none())
        .collect();

    if active.is_empty() {
        if inputs.secrets_error.is_none() {
            coverage = coverage.and(false, CoverageReason::OutOfLicence);
            observations.push(obs(
                "secrets-manager-empty",
                "Secrets Manager unused",
                "Zero active secrets found in DigitalOcean Secrets Manager (optional service; accounts using an external vault report insufficientEvidence, never fail)."
                    .to_owned(),
                "GET /v2/security/secrets",
                observed_at,
            ));
        }
        return Evaluation {
            rule: SECRETS_MANAGER_ROTATION_HYGIENE,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "No active secrets observed in DigitalOcean Secrets Manager.".to_owned(),
            blocking_settings: Vec::new(),
        };
    }

    let Some(limit) = checked_days(observed_at, max_days) else {
        observations.push(obs(
            "param-max-secret-age-days",
            "Out-of-range parameter: maxSecretAgeDays",
            format!("maxSecretAgeDays={max_days} exceeds representable calendar duration."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: SECRETS_MANAGER_ROTATION_HYGIENE,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: format!("maxSecretAgeDays={max_days} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut missing_ts = false;

    for secret in active {
        if exempt.contains(secret.name.trim()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let ts = secret.updated_at.or(secret.created_at);
        match ts {
            None => {
                missing_ts = true;
                observations.push(obs(
                    format!("secret-{}-{}", secret.region, secret.name),
                    format!("Secret {}", secret.name),
                    format!(
                        "region={}, version={} — updated_at/created_at missing.",
                        secret.region, secret.version
                    ),
                    "GET /v2/security/secrets",
                    observed_at,
                ));
            }
            Some(updated_at) => {
                let age = observed_at.signed_duration_since(updated_at);
                let age_days = age.num_days().max(0);
                let stale = age > limit;
                if stale {
                    failures.scoped(
                        "secret",
                        &secret.region,
                        &secret.name,
                        &format!("{}/{}", secret.region, secret.name),
                    );
                }
                observations.push(obs(
                    format!("secret-{}-{}", secret.region, secret.name),
                    format!("Secret {}", secret.name),
                    format!(
                        "region={}, version={}, updated_at={}, age={}d (limit {}d) — {} (metadata only).",
                        secret.region,
                        secret.version,
                        updated_at.to_rfc3339(),
                        age_days,
                        max_days,
                        if stale { "FAIL: stale secret" } else { "PASS" }
                    ),
                    "GET /v2/security/secrets",
                    observed_at,
                ));
            }
        }
    }

    failures.incomplete |= missing_ts;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_ts {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: SECRETS_MANAGER_ROTATION_HYGIENE,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} active Secrets Manager secret(s) against {max_days}d age limit; {failing} stale."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 31: `digitalocean-cspm-recent-scan-completed`.
pub(super) fn cspm_recent_scan_completed(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = inputs.cspm_latest_scan.is_some() || inputs.cspm_settings.is_some();
    if let Some(err) = inputs.cspm_scan_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "cspm-scan-error",
            "CSPM latest scan read error",
            err.describe(PERMS_SECURITY),
            "GET /v2/security/scans/latest",
            observed_at,
        ));
    }
    if let Some(err) = inputs.cspm_scans_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "cspm-scans-error",
            "CSPM scans listing read error",
            err.describe(PERMS_SECURITY),
            "GET /v2/security/scans",
            observed_at,
        ));
    }
    if let Some(err) = inputs.cspm_settings_error {
        if params.require_basic_workload_coverage == Some(true) {
            coverage = coverage.and(observed_any, err.coverage_reason());
            observations.push(obs(
                "cspm-settings-error",
                "CSPM settings read error",
                err.describe(PERMS_SECURITY),
                "GET /v2/security/settings",
                observed_at,
            ));
        } else {
            observations.push(obs(
                "cspm-settings-note",
                "CSPM settings informational note",
                format!(
                    "Optional /v2/security/settings read did not complete ({}); requireBasicWorkloadCoverage is disabled.",
                    err.describe(PERMS_SECURITY)
                ),
                "GET /v2/security/settings",
                observed_at,
            ));
        }
    }

    let Some(max_scan_age_days) = params.max_scan_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-scan-age-days",
            "Missing parameter: maxScanAgeDays",
            "Configure maxScanAgeDays to evaluate CSPM manual scan freshness.".to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CSPM_RECENT_SCAN_COMPLETED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "maxScanAgeDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum CSPM scan age"],
        };
    };

    let Some(latest) = inputs.cspm_latest_scan.as_ref() else {
        return Evaluation {
            rule: CSPM_RECENT_SCAN_COMPLETED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "Latest CSPM scan status could not be read.".to_owned(),
            blocking_settings: Vec::new(),
        };
    };

    let Some(limit) = checked_days(observed_at, max_scan_age_days) else {
        observations.push(obs(
            "param-max-scan-age-days",
            "Out-of-range parameter: maxScanAgeDays",
            format!("maxScanAgeDays={max_scan_age_days} exceeds representable calendar duration."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: CSPM_RECENT_SCAN_COMPLETED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: format!(
                "maxScanAgeDays={max_scan_age_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let status = latest.status.trim().to_ascii_uppercase();
    let mut failures = super::Failures::default();
    let mut scan_undetermined = false;

    match status.as_str() {
        "CSPM_NOT_ENABLED" | "SCAN_NOT_RUN" | "FAILED" => {
            if status == "FAILED" {
                failures.record("scan", &latest.id, &latest.id);
            } else {
                failures.unnamed();
            }
            observations.push(obs(
                "cspm-latest-scan",
                "CSPM latest scan",
                format!(
                    "scan_id={}, status={status} — FAIL (CSPM Free plan is $0 across all regions).",
                    latest.id
                ),
                "GET /v2/security/scans/latest",
                observed_at,
            ));
        }
        "IN_PROGRESS" => match inputs.cspm_prior_completed_scan.as_ref() {
            Some(prior) if prior.status.eq_ignore_ascii_case("COMPLETED") => {
                match prior.created_at {
                    Some(prior_ts) if observed_at.signed_duration_since(prior_ts) <= limit => {
                        observations.push(obs(
                            "cspm-latest-scan",
                            "CSPM scan in progress with recent completed scan",
                            format!(
                                "latest_scan={} is IN_PROGRESS; prior COMPLETED scan {} created_at={} is within {max_scan_age_days}d — PASS.",
                                latest.id,
                                prior.id,
                                prior_ts.to_rfc3339()
                            ),
                            "GET /v2/security/scans",
                            observed_at,
                        ));
                    }
                    Some(prior_ts) => {
                        failures.record("scan", &prior.id, &prior.id);
                        observations.push(obs(
                            "cspm-latest-scan",
                            "CSPM scan in progress with stale prior scan",
                            format!(
                                "latest_scan={} is IN_PROGRESS and prior COMPLETED scan {} created_at={} is older than {max_scan_age_days}d — FAIL.",
                                latest.id,
                                prior.id,
                                prior_ts.to_rfc3339()
                            ),
                            "GET /v2/security/scans",
                            observed_at,
                        ));
                    }
                    None => {
                        scan_undetermined = true;
                        observations.push(obs(
                            "cspm-latest-scan",
                            "CSPM scan in progress with prior completed scan missing timestamp",
                            format!(
                                "latest_scan={} is IN_PROGRESS; prior COMPLETED scan {} has created_at=none — insufficientEvidence.",
                                latest.id, prior.id
                            ),
                            "GET /v2/security/scans",
                            observed_at,
                        ));
                    }
                }
            }
            _ => {
                scan_undetermined = true;
                observations.push(obs(
                    "cspm-latest-scan",
                    "CSPM scan in progress",
                    format!(
                        "scan_id={} is IN_PROGRESS with no prior completed scan — insufficientEvidence.",
                        latest.id
                    ),
                    "GET /v2/security/scans/latest",
                    observed_at,
                ));
            }
        },
        "COMPLETED" => match latest.created_at {
            None => {
                scan_undetermined = true;
                observations.push(obs(
                    "cspm-latest-scan",
                    "CSPM completed scan missing timestamp",
                    format!("scan_id={}, status=COMPLETED, created_at=none.", latest.id),
                    "GET /v2/security/scans/latest",
                    observed_at,
                ));
            }
            Some(created_at) => {
                let age = observed_at.signed_duration_since(created_at);
                let age_days = age.num_days().max(0);
                if age > limit {
                    failures.record("scan", &latest.id, &latest.id);
                }
                observations.push(obs(
                    "cspm-latest-scan",
                    "CSPM latest completed scan",
                    format!(
                        "scan_id={}, status=COMPLETED, created_at={}, age={}d (limit {}d) — {}.",
                        latest.id,
                        created_at.to_rfc3339(),
                        age_days,
                        max_scan_age_days,
                        if age > limit {
                            "FAIL: scan is stale"
                        } else {
                            "PASS"
                        }
                    ),
                    "GET /v2/security/scans/latest",
                    observed_at,
                ));
            }
        },
        other => {
            scan_undetermined = true;
            observations.push(obs(
                "cspm-latest-scan",
                "CSPM scan status",
                format!("scan_id={}, unrecognized status={other}.", latest.id),
                "GET /v2/security/scans/latest",
                observed_at,
            ));
        }
    }

    let mut basic_plan_missing = false;
    if let Some(settings) = inputs.cspm_settings.as_ref() {
        observations.push(obs(
            "cspm-tier-coverage",
            "CSPM tier coverage",
            format!(
                "basic_tier_coverage={}, basic_workloads={}, basic_tags={}, suppressions={}.",
                settings.has_basic_tier_coverage,
                settings.basic_covered_workloads,
                settings.basic_covered_tags,
                settings.suppressions_count
            ),
            "GET /v2/security/settings",
            observed_at,
        ));
        if params.require_basic_workload_coverage == Some(true) && !settings.has_basic_tier_coverage
        {
            basic_plan_missing = true;
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
            observations.push(obs(
                "cspm-basic-plan-gate",
                "CSPM Basic workload plan not subscribed",
                "requireBasicWorkloadCoverage is true, but paid CSPM Basic ($5/workload/month) is not active; reporting insufficientEvidence (OutOfLicence), never fail."
                    .to_owned(),
                "GET /v2/security/settings",
                observed_at,
            ));
        }
    } else if params.require_basic_workload_coverage == Some(true) {
        basic_plan_missing = true;
        if inputs.cspm_settings_error.is_none() {
            coverage = coverage.and(true, CoverageReason::OutOfLicence);
        }
    }

    failures.incomplete |= scan_undetermined || basic_plan_missing;
    let evaluated = if failures.count > 0 {
        Outcome::Failed
    } else if scan_undetermined || basic_plan_missing {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: CSPM_RECENT_SCAN_COMPLETED,
        coverage,
        evaluated,
        evaluated_count: 1,
        failures,
        observations,
        description: format!(
            "CSPM latest scan status={status} (maxScanAgeDays={max_scan_age_days})."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 32: `digitalocean-cspm-no-critical-high-findings`.
pub(super) fn cspm_no_critical_high_findings(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any =
        inputs.cspm_latest_scan.is_some() || !inputs.cspm_critical_high_findings.is_empty();
    for (key, source, err) in [
        (
            "cspm-scan-error",
            "GET /v2/security/scans/latest",
            inputs.cspm_scan_error,
        ),
        (
            "cspm-findings-error",
            "GET /v2/security/scans/latest?severity=CRITICAL|HIGH",
            inputs.cspm_findings_error,
        ),
    ] {
        if let Some(err) = err {
            coverage = coverage.and(observed_any, err.coverage_reason());
            observations.push(obs(
                key,
                "CSPM findings read error",
                err.describe(PERMS_SECURITY),
                source,
                observed_at,
            ));
        }
    }
    if let Some(err) = inputs.cspm_settings_error {
        observations.push(obs(
            "cspm-settings-note",
            "CSPM settings informational note",
            format!(
                "Optional /v2/security/settings read did not complete ({}); findings evaluation uses /v2/security/scans/latest directly.",
                err.describe(PERMS_SECURITY)
            ),
            "GET /v2/security/settings",
            observed_at,
        ));
    }

    let (Some(max_scan_age_days), Some(max_finding_age_days)) =
        (params.max_scan_age_days, params.max_finding_age_days)
    else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        let mut blocking_settings = Vec::new();
        if params.max_scan_age_days.is_none() {
            blocking_settings.push("Maximum CSPM scan age");
        }
        if params.max_finding_age_days.is_none() {
            blocking_settings.push("Maximum CSPM finding age");
        }
        observations.push(obs(
            "param-cspm-findings",
            "Missing CSPM finding parameters",
            "Configure both maxScanAgeDays and maxFindingAgeDays to evaluate CSPM CRITICAL/HIGH findings."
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
            description: "maxScanAgeDays and/or maxFindingAgeDays parameters are not configured."
                .to_owned(),
            blocking_settings,
        };
    };

    if let Some(settings) = inputs.cspm_settings.as_ref() {
        let scope_note = if settings.has_basic_tier_coverage {
            format!(
                "Basic plan active ({} workloads, {} tags) + Free Standard rules; suppressions={}.",
                settings.basic_covered_workloads,
                settings.basic_covered_tags,
                settings.suppressions_count
            )
        } else if is_v1 {
            "Free plan Standard rules only (IAM, access tokens, Spaces public-write, Volumes, Load Balancers, Firewalls, VPCs, DOCR); paid Basic workload rules (Droplets/DBs/DOKS) not active."
                .to_owned()
        } else {
            "Free plan Standard rules only (IAM configurations, Volumes, Load balancers, Firewalls, VPCs, DOCR repositories, access tokens, and domains); paid Basic workload rules (Droplets/DBs/DOKS) not active."
                .to_owned()
        };
        observations.push(obs(
            "cspm-tier-scope",
            "CSPM findings tier scope",
            scope_note,
            "GET /v2/security/settings",
            observed_at,
        ));
    }

    let Some(latest) = inputs.cspm_latest_scan.as_ref() else {
        return Evaluation {
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "Latest CSPM scan was not returned.".to_owned(),
            blocking_settings: Vec::new(),
        };
    };

    let Some(scan_limit) = checked_days(observed_at, max_scan_age_days) else {
        observations.push(obs(
            "param-max-scan-age-days",
            "Out-of-range parameter: maxScanAgeDays",
            format!("maxScanAgeDays={max_scan_age_days} exceeds representable calendar duration."),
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
            description: format!(
                "maxScanAgeDays={max_scan_age_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let scan_fresh = latest.status.eq_ignore_ascii_case("COMPLETED")
        && latest
            .created_at
            .is_some_and(|ts| observed_at.signed_duration_since(ts) <= scan_limit);
    if !scan_fresh {
        observations.push(obs(
            "cspm-scan-not-fresh",
            "No fresh completed CSPM scan",
            format!(
                "scan_id={}, status={}, created_at={:?} — insufficientEvidence (scan must be COMPLETED within {max_scan_age_days}d; never fails when CSPM is not enabled or scan is stale).",
                latest.id, latest.status, latest.created_at
            ),
            "GET /v2/security/scans/latest",
            observed_at,
        ));
        return Evaluation {
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: format!(
                "No completed CSPM scan within {max_scan_age_days}d (status={}).",
                latest.status
            ),
            blocking_settings: Vec::new(),
        };
    }

    let Some(finding_limit) = checked_days(observed_at, max_finding_age_days) else {
        observations.push(obs(
            "param-max-finding-age-days",
            "Out-of-range parameter: maxFindingAgeDays",
            format!(
                "maxFindingAgeDays={max_finding_age_days} exceeds representable calendar duration."
            ),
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
            description: format!(
                "maxFindingAgeDays={max_finding_age_days} is out of representable range."
            ),
            blocking_settings: Vec::new(),
        };
    };
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut undetermined = false;

    for (idx, finding) in inputs.cspm_critical_high_findings.iter().enumerate() {
        let sev = finding.severity.trim().to_ascii_uppercase();
        if (is_v1 && finding.suppressed) || !matches!(sev.as_str(), "CRITICAL" | "HIGH") {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let overdue = if max_finding_age_days == 0 {
            true
        } else {
            match finding.found_at {
                Some(ts) => observed_at.signed_duration_since(ts) > finding_limit,
                None => {
                    undetermined = true;
                    false
                }
            }
        };
        if overdue {
            failures.count += 1;
            let urns: BTreeSet<_> = finding.affected_resource_urns.iter().collect();
            if urns.is_empty() || urns.len() as u64 != finding.affected_resources_count {
                failures.incomplete = true;
            }
            for urn in urns {
                failures.identify("resource", urn, urn);
            }
        }
        let obs_key = if is_v1 {
            format!("cspm-finding-{}", finding.uuid)
        } else {
            let finding_uuid = finding.uuid.trim();
            if finding_uuid.is_empty() {
                format!("cspm-finding-{idx}")
            } else {
                format!("cspm-finding-{finding_uuid}")
            }
        };
        observations.push(obs(
            obs_key,
            format!("CSPM {sev}: {}", finding.name),
            format!(
                "rule_uuid={}, affected={}, urns=[{}], found_at={} — {}.",
                finding.rule_uuid,
                finding.affected_resources_count,
                finding.affected_resource_urns.join(", "),
                finding
                    .found_at
                    .map_or_else(|| "none".to_owned(), |d| d.to_rfc3339()),
                if overdue {
                    "FAIL: exceeds grace period"
                } else {
                    "within grace period"
                }
            ),
            "GET /v2/security/scans/latest",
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
        Outcome::Passed
    };
    let kind_label = if is_v1 { "unsuppressed" } else { "active" };
    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} {kind_label} CRITICAL/HIGH CSPM finding(s); {failing} overdue."
        ),
        blocking_settings: Vec::new(),
    }
}
