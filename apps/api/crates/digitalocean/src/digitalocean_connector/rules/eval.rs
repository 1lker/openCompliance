//! Evaluators for DigitalOcean rules 1–12: Spaces keys, SSH keys, log export, MicroVM tokens,
//! Cloud Firewalls, Droplet firewall coverage, VPC custom isolation, and Load Balancers.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::{
    DROPLETS_HAVE_FIREWALL, Evaluation, FIREWALL_NO_OPEN_ADMIN_PORTS,
    FIREWALL_NO_OPEN_SENSITIVE_PORTS, HTTP_PORT, HTTPS_PORT, Inputs, LB_HTTPS_AND_REDIRECT,
    LB_STRONG_TLS_CIPHER_POLICY, MICROVM_TOKENS_EXPIRE, PERMS_DROPLET_FIREWALL, PERMS_FIREWALL,
    PERMS_LOAD_BALANCER, PERMS_LOG_EXPORT, PERMS_MICROVM, PERMS_SPACES_KEYS, PERMS_SSH_KEYS,
    PERMS_VPC_ISOLATION, Parameters, RDP_PORT, SPACES_KEYS_LEAST_PRIVILEGE, SPACES_KEYS_ROTATED,
    SSH_KEYS_APPROVED_INVENTORY, SSH_KEYS_STRONG_ALGORITHMS, SSH_PORT, SourceError,
    VPC_CUSTOM_ISOLATION, checked_days, firewall_ports_cover, obs, open_to_internet,
    parse_ssh_public_key,
};
use crate::connector_contract::{
    Coverage, CoverageReason, CoverageState, Outcome, RuleIdentity, passed_unless_empty,
};

const APPROVED_NON_RSA_SSH_ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
];

/// Rule 1: `digitalocean-spaces-keys-least-privilege`.
pub(super) fn spaces_keys_least_privilege(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.spaces_keys_error {
        coverage = coverage.and(!inputs.spaces_keys.is_empty(), err.coverage_reason());
        observations.push(obs(
            "spaces-keys-error",
            "Spaces keys listing error",
            err.describe(PERMS_SPACES_KEYS),
            "GET /v2/spaces/keys",
            observed_at,
        ));
    }

    let approved: BTreeSet<&str> = params
        .approved_full_access_key_names
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut failures = super::Failures::default();

    for key in &inputs.spaces_keys {
        let has_fullaccess = key
            .grants
            .iter()
            .any(|g| g.permission.trim().eq_ignore_ascii_case("fullaccess"));
        let is_approved = approved.contains(key.name.trim());
        let non_compliant = has_fullaccess && !is_approved;
        if non_compliant {
            failures.spaces_key(key);
        }
        let grants_summary = if key.grants.is_empty() {
            "none".to_owned()
        } else {
            key.grants
                .iter()
                .map(|g| {
                    if g.bucket.is_empty() {
                        g.permission.clone()
                    } else {
                        format!("{}:{}", g.bucket, g.permission)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let status = if non_compliant {
            "FAIL: holds unapproved fullaccess grant"
        } else if has_fullaccess {
            "PASS: fullaccess explicitly approved"
        } else {
            "PASS: bucket-scoped permissions"
        };
        observations.push(obs(
            format!("spaces-key-{}", key.access_key),
            format!("Spaces key {}", key.name),
            format!(
                "access_key={}, grants=[{}], approved_fullaccess={} — {status}.",
                key.access_key, grants_summary, is_approved
            ),
            "GET /v2/spaces/keys",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(inputs.spaces_keys.len())
    };
    let total = inputs.spaces_keys.len();
    Evaluation {
        rule: SPACES_KEYS_LEAST_PRIVILEGE,
        coverage,
        evaluated,
        evaluated_count: total,
        failures,
        observations,
        description: format!(
            "Evaluated {total} Spaces access keys; {failing} unapproved fullaccess key(s)."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 2: `digitalocean-spaces-keys-rotated`.
pub(super) fn spaces_keys_rotated(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.spaces_keys_error {
        coverage = coverage.and(!inputs.spaces_keys.is_empty(), err.coverage_reason());
        observations.push(obs(
            "spaces-keys-error",
            "Spaces keys listing error",
            err.describe(PERMS_SPACES_KEYS),
            "GET /v2/spaces/keys",
            observed_at,
        ));
    }

    let Some(max_days) = params.max_spaces_key_age_days else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-max-spaces-key-age-days",
            "Missing parameter: maxSpacesKeyAgeDays",
            "Configure maxSpacesKeyAgeDays to evaluate Spaces access key rotation age.".to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: SPACES_KEYS_ROTATED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.spaces_keys.len(),
            failures: Default::default(),
            observations,
            description: "maxSpacesKeyAgeDays parameter is not configured.".to_owned(),
            blocking_settings: vec!["Maximum Spaces key age"],
        };
    };

    let Some(limit) = checked_days(observed_at, max_days) else {
        observations.push(obs(
            "param-max-spaces-key-age-days",
            "Out-of-range parameter: maxSpacesKeyAgeDays",
            format!("maxSpacesKeyAgeDays={max_days} exceeds representable calendar duration."),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: SPACES_KEYS_ROTATED,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.spaces_keys.len(),
            failures: Default::default(),
            observations,
            description: format!("maxSpacesKeyAgeDays={max_days} is out of representable range."),
            blocking_settings: Vec::new(),
        };
    };
    let mut failures = super::Failures::default();
    let mut missing_timestamp = false;

    for key in &inputs.spaces_keys {
        match key.created_at {
            None => {
                missing_timestamp = true;
                observations.push(obs(
                    format!("spaces-key-{}", key.access_key),
                    format!("Spaces key {}", key.name),
                    format!(
                        "access_key={} has no created_at timestamp; cannot verify age against {}d limit.",
                        key.access_key, max_days
                    ),
                    "GET /v2/spaces/keys",
                    observed_at,
                ));
            }
            Some(created_at) => {
                let age = observed_at.signed_duration_since(created_at);
                let age_days = age.num_days().max(0);
                let stale = age > limit;
                if stale {
                    failures.spaces_key(key);
                }
                observations.push(obs(
                    format!("spaces-key-{}", key.access_key),
                    format!("Spaces key {}", key.name),
                    format!(
                        "access_key={}, created_at={}, age={}d (limit {}d) — {}.",
                        key.access_key,
                        created_at.to_rfc3339(),
                        age_days,
                        max_days,
                        if stale { "FAIL: exceeds limit" } else { "PASS" }
                    ),
                    "GET /v2/spaces/keys",
                    observed_at,
                ));
            }
        }
    }

    failures.incomplete |= missing_timestamp;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_timestamp {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.spaces_keys.len())
    };
    let total = inputs.spaces_keys.len();
    Evaluation {
        rule: SPACES_KEYS_ROTATED,
        coverage,
        evaluated,
        evaluated_count: total,
        failures,
        observations,
        description: format!(
            "Evaluated {total} Spaces access keys against {max_days}-day limit; {failing} overdue."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 3: `digitalocean-ssh-keys-strong-algorithms`.
pub(super) fn ssh_keys_strong_algorithms(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.ssh_keys_error {
        coverage = coverage.and(!inputs.ssh_keys.is_empty(), err.coverage_reason());
        observations.push(obs(
            "ssh-keys-error",
            "SSH keys listing error",
            err.describe(PERMS_SSH_KEYS),
            "GET /v2/account/keys",
            observed_at,
        ));
    }

    let mut failures = super::Failures::default();
    let mut undetermined = false;
    let mut missing_min_rsa_bits = false;

    for key in &inputs.ssh_keys {
        match parse_ssh_public_key(&key.public_key) {
            None => {
                undetermined = true;
                observations.push(obs(
                    format!("ssh-key-{}", key.id),
                    format!("SSH key {}", key.name),
                    format!(
                        "id={}, fingerprint={} — public_key could not be parsed.",
                        key.id, key.fingerprint
                    ),
                    "GET /v2/account/keys",
                    observed_at,
                ));
            }
            Some(parsed) => {
                if APPROVED_NON_RSA_SSH_ALGORITHMS.contains(&parsed.algorithm.as_str()) {
                    observations.push(obs(
                        format!("ssh-key-{}", key.id),
                        format!("SSH key {}", key.name),
                        format!(
                            "id={}, fingerprint={}, algorithm={} — PASS.",
                            key.id, key.fingerprint, parsed.algorithm
                        ),
                        "GET /v2/account/keys",
                        observed_at,
                    ));
                } else if parsed.algorithm == "ssh-rsa" {
                    match (params.min_rsa_key_bits, parsed.rsa_bits) {
                        (None, Some(bits)) => {
                            undetermined = true;
                            missing_min_rsa_bits = true;
                            let observed = coverage.state() != CoverageState::Unknown;
                            coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                            observations.push(obs(
                                format!("ssh-key-{}", key.id),
                                format!("SSH key {}", key.name),
                                format!(
                                    "id={}, fingerprint={}, algorithm=ssh-rsa ({bits} bits) — minRsaKeyBits is not configured.",
                                    key.id, key.fingerprint
                                ),
                                "GET /v2/account/keys",
                                observed_at,
                            ));
                        }
                        (Some(min_bits), Some(bits)) if bits >= min_bits => {
                            observations.push(obs(
                                format!("ssh-key-{}", key.id),
                                format!("SSH key {}", key.name),
                                format!(
                                    "id={}, fingerprint={}, algorithm=ssh-rsa ({bits} bits >= {min_bits}) — PASS.",
                                    key.id, key.fingerprint
                                ),
                                "GET /v2/account/keys",
                                observed_at,
                            ));
                        }
                        (Some(min_bits), Some(bits)) => {
                            failures.record("ssh-key", &key.id.to_string(), &key.name);
                            observations.push(obs(
                                format!("ssh-key-{}", key.id),
                                format!("SSH key {}", key.name),
                                format!(
                                    "id={}, fingerprint={}, algorithm=ssh-rsa ({bits} bits < {min_bits}) — FAIL.",
                                    key.id, key.fingerprint
                                ),
                                "GET /v2/account/keys",
                                observed_at,
                            ));
                        }
                        (_, None) => {
                            undetermined = true;
                            observations.push(obs(
                                format!("ssh-key-{}", key.id),
                                format!("SSH key {}", key.name),
                                format!(
                                    "id={}, fingerprint={} — RSA modulus bit length could not be determined.",
                                    key.id, key.fingerprint
                                ),
                                "GET /v2/account/keys",
                                observed_at,
                            ));
                        }
                    }
                } else {
                    failures.record("ssh-key", &key.id.to_string(), &key.name);
                    observations.push(obs(
                        format!("ssh-key-{}", key.id),
                        format!("SSH key {}", key.name),
                        format!(
                            "id={}, fingerprint={}, algorithm={} — FAIL: deprecated or unapproved algorithm.",
                            key.id, key.fingerprint, parsed.algorithm
                        ),
                        "GET /v2/account/keys",
                        observed_at,
                    ));
                }
            }
        }
    }

    failures.incomplete |= undetermined;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if undetermined {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(inputs.ssh_keys.len())
    };
    let total = inputs.ssh_keys.len();
    Evaluation {
        rule: SSH_KEYS_STRONG_ALGORITHMS,
        coverage,
        evaluated,
        evaluated_count: total,
        failures,
        observations,
        description: format!(
            "Evaluated {total} team SSH key(s); {failing} weak or deprecated key(s)."
        ),
        blocking_settings: if missing_min_rsa_bits {
            vec!["Minimum RSA key size"]
        } else {
            Vec::new()
        },
    }
}

/// Rule 4: `digitalocean-ssh-keys-approved-inventory`.
pub(super) fn ssh_keys_approved_inventory(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.ssh_keys_error {
        coverage = coverage.and(!inputs.ssh_keys.is_empty(), err.coverage_reason());
        observations.push(obs(
            "ssh-keys-error",
            "SSH keys listing error",
            err.describe(PERMS_SSH_KEYS),
            "GET /v2/account/keys",
            observed_at,
        ));
    }

    let Some(approved_list) = params.approved_ssh_key_fingerprints.as_ref() else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-approved-ssh-fingerprints",
            "Missing parameter: approvedSshKeyFingerprints",
            "Configure approvedSshKeyFingerprints to audit registered team SSH keys.".to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: SSH_KEYS_APPROVED_INVENTORY,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.ssh_keys.len(),
            failures: Default::default(),
            observations,
            description: "approvedSshKeyFingerprints parameter is not configured.".to_owned(),
            blocking_settings: vec!["Approved SSH key fingerprints"],
        };
    };

    let approved: BTreeSet<&str> = approved_list.iter().map(String::as_str).collect();
    let mut failures = super::Failures::default();

    for key in &inputs.ssh_keys {
        let fp = key.fingerprint.trim().to_ascii_lowercase();
        let ok = approved.contains(fp.as_str());
        if !ok {
            failures.record("ssh-key", &key.id.to_string(), &key.name);
        }
        observations.push(obs(
            format!("ssh-key-{}", key.id),
            format!("SSH key {}", key.name),
            format!(
                "id={}, fingerprint={} — {}.",
                key.id,
                key.fingerprint,
                if ok {
                    "PASS: approved"
                } else {
                    "FAIL: fingerprint not in approvedSshKeyFingerprints"
                }
            ),
            "GET /v2/account/keys",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else {
        passed_unless_empty(inputs.ssh_keys.len())
    };
    let total = inputs.ssh_keys.len();
    Evaluation {
        rule: SSH_KEYS_APPROVED_INVENTORY,
        coverage,
        evaluated,
        evaluated_count: total,
        failures,
        observations,
        description: format!("Evaluated {total} team SSH key(s); {failing} unapproved key(s)."),
        blocking_settings: Vec::new(),
    }
}

/// Rule 5: `digitalocean-log-export-configured`.
pub(super) fn log_export_configured(
    rule: RuleIdentity,
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let is_v1 = rule.version.ends_with("@1");
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();

    if let Some(err) = inputs.monitoring_sinks_error {
        observations.push(obs(
            "monitoring-sinks-error",
            "Monitoring log sinks read error",
            err.describe(&["monitoring:read"]),
            "GET /v2/monitoring/sinks",
            observed_at,
        ));
    }
    if let Some(err) = inputs.apps_error {
        observations.push(obs(
            "apps-log-dest-error",
            "App Platform read error",
            err.describe(&["app:read", "regions:read", "sizes:read", "actions:read"]),
            "GET /v2/apps",
            observed_at,
        ));
    }
    let insights_optional_omitted = !is_v1
        && matches!(
            inputs.insights_log_export_error,
            Some(SourceError::NotSupported | SourceError::PermissionDenied)
        );
    if let Some(err) = inputs.insights_log_export_error {
        if insights_optional_omitted {
            observations.push(obs(
                "insights-log-export-note",
                "Optional Insights log export note",
                format!(
                    "Optional /v2/insights/log-export/* was not read ({err:?}); evaluating Monitoring sinks and App Platform log destinations."
                ),
                "GET /v2/insights/log-export/policies",
                observed_at,
            ));
        } else {
            observations.push(obs(
                "insights-log-export-error",
                "Insights log export read status",
                err.describe(&["insights:read"]),
                "GET /v2/insights/log-export/policies",
                observed_at,
            ));
        }
    }

    let app_log_dest_count: usize = inputs.apps.iter().map(|a| a.log_destinations.len()).sum();
    let insights_provisioned =
        !inputs.insights_log_destinations.is_empty() || !inputs.insights_log_policies.is_empty();
    let monitoring_provisioned = !inputs.monitoring_sinks.is_empty();
    let app_provisioned = app_log_dest_count > 0;
    let any_provisioned = insights_provisioned || monitoring_provisioned || app_provisioned;

    let mut recorded_err = false;
    for err in [inputs.monitoring_sinks_error, inputs.apps_error]
        .into_iter()
        .flatten()
    {
        if !matches!(err, SourceError::NotSupported) {
            coverage = coverage.and(any_provisioned, err.coverage_reason());
            recorded_err = true;
        }
    }
    if let Some(err) = inputs.insights_log_export_error
        && !insights_optional_omitted
        && !(is_v1 && matches!(err, SourceError::NotSupported))
    {
        coverage = coverage.and(any_provisioned, err.coverage_reason());
        recorded_err = true;
    }

    if !any_provisioned {
        if !recorded_err {
            coverage = coverage.and(false, CoverageReason::OutOfLicence);
            let detail = if insights_optional_omitted {
                format!(
                    "Optional Insights log export was not inspected (insights:read omitted or endpoint unavailable), and zero Monitoring OpenSearch sinks and zero App Platform log_destinations were found. Paid log forwarding ($0.10/GB Insights, OpenSearch sinks, or external SIEM; blocked under HIPAA BAA for Insights) reads insufficientEvidence rather than fail. Scopes: [{}].",
                    PERMS_LOG_EXPORT.join(", ")
                )
            } else {
                format!(
                    "Zero Insights log-export policies/destinations, zero Monitoring OpenSearch sinks, and zero App Platform log_destinations found. Paid log forwarding ($0.10/GB Insights, OpenSearch sinks, or external SIEM; blocked under HIPAA BAA for Insights) reads insufficientEvidence rather than fail. Scopes: [{}].",
                    PERMS_LOG_EXPORT.join(", ")
                )
            };
            observations.push(obs(
                "log-export-unprovisioned",
                "External log forwarding not provisioned",
                detail,
                "DigitalOcean Insights / Monitoring / Apps API",
                observed_at,
            ));
        }
        return Evaluation {
            rule,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: "No external DigitalOcean log forwarding paths are provisioned."
                .to_owned(),
            blocking_settings: Vec::new(),
        };
    }

    let mut failures = super::Failures::default();
    let mut has_passing_path = false;
    let mut has_undetermined_path = false;
    let mut missing_min_log_retention = false;

    // 1. Insights OTLP/HTTP log export
    // Delivery status enum per DO OpenAPI v2 (`log_export_destination.status.delivery_status`):
    // DELIVERY_STATUS_ACTIVE | DELIVERY_STATUS_ERROR | DELIVERY_STATUS_PENDING |
    // DELIVERY_STATUS_STALE | DELIVERY_STATUS_DISABLED | DELIVERY_STATUS_UNSPECIFIED.
    // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
    if insights_provisioned {
        let active_dests: BTreeSet<&str> = inputs
            .insights_log_destinations
            .iter()
            .filter(|d| {
                d.enabled
                    && d.status
                        .trim()
                        .eq_ignore_ascii_case("DELIVERY_STATUS_ACTIVE")
            })
            .map(|d| d.uuid.as_str())
            .collect();
        let pending_dests: BTreeSet<&str> = inputs
            .insights_log_destinations
            .iter()
            .filter(|d| {
                d.enabled
                    && matches!(
                        d.status.trim().to_ascii_uppercase().as_str(),
                        "" | "DELIVERY_STATUS_PENDING" | "DELIVERY_STATUS_UNSPECIFIED"
                    )
            })
            .map(|d| d.uuid.as_str())
            .collect();
        let active_policies: Vec<&super::InsightsLogPolicy> = inputs
            .insights_log_policies
            .iter()
            .filter(|p| p.enabled && active_dests.contains(p.destination_uuid.as_str()))
            .collect();
        let pending_policies: Vec<&super::InsightsLogPolicy> = inputs
            .insights_log_policies
            .iter()
            .filter(|p| p.enabled && pending_dests.contains(p.destination_uuid.as_str()))
            .collect();

        let in_scope_regions = params.in_scope_regions.as_deref().filter(|r| !r.is_empty());
        let insights_ok = match in_scope_regions {
            Some(regions) => regions.iter().all(|region| {
                active_policies
                    .iter()
                    .any(|p| p.region.trim().eq_ignore_ascii_case(region))
            }),
            None => !active_policies.is_empty(),
        };
        let insights_pending_only = !insights_ok
            && match in_scope_regions {
                Some(regions) => regions.iter().all(|region| {
                    active_policies
                        .iter()
                        .chain(pending_policies.iter())
                        .any(|p| p.region.trim().eq_ignore_ascii_case(region))
                }),
                None => !pending_policies.is_empty(),
            };

        if insights_ok {
            has_passing_path = true;
            observations.push(obs(
                "insights-log-export",
                "Insights log export",
                format!(
                    "{} active policy/destination pair(s) with DELIVERY_STATUS_ACTIVE covering in-scope regions — PASS.",
                    active_policies.len()
                ),
                "GET /v2/insights/log-export/policies",
                observed_at,
            ));
        } else if insights_pending_only {
            has_undetermined_path = true;
            observations.push(obs(
                "insights-log-export",
                "Insights log export",
                format!(
                    "Insights log export is provisioned ({} destinations, {} policies) but delivery_status is pending/unspecified — insufficientEvidence.",
                    inputs.insights_log_destinations.len(),
                    inputs.insights_log_policies.len()
                ),
                "GET /v2/insights/log-export/policies",
                observed_at,
            ));
        } else {
            failures.unnamed();
            observations.push(obs(
                "insights-log-export",
                "Insights log export",
                format!(
                    "Insights log export is provisioned ({} destinations, {} policies) but disabled, unhealthy delivery_status, or missing active coverage for in-scope regions — FAIL.",
                    inputs.insights_log_destinations.len(),
                    inputs.insights_log_policies.len()
                ),
                "GET /v2/insights/log-export/policies",
                observed_at,
            ));
        }
    }

    // 2. Monitoring OpenSearch sinks
    if monitoring_provisioned {
        match params.min_log_retention_days {
            None => {
                has_undetermined_path = true;
                missing_min_log_retention = true;
                let observed = coverage.state() != CoverageState::Unknown;
                coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                observations.push(obs(
                    "monitoring-sinks-param",
                    "Monitoring OpenSearch sinks retention parameter missing",
                    format!(
                        "{} Monitoring log sink(s) configured, but minLogRetentionDays is not set — insufficientEvidence.",
                        inputs.monitoring_sinks.len()
                    ),
                    "GET /v2/monitoring/sinks",
                    observed_at,
                ));
            }
            Some(min_days) => {
                let mut sink_failed = false;
                let mut unknown_retention = false;
                for sink in &inputs.monitoring_sinks {
                    let retention = sink.retention_days;
                    let below = retention.is_some_and(|days| days < min_days);
                    if below {
                        sink_failed = true;
                        failures.record("monitoring-sink", &sink.id, &sink.name);
                    } else if retention.is_none() {
                        unknown_retention = true;
                    }
                    observations.push(obs(
                        format!("monitoring-sink-{}", sink.id),
                        format!("Monitoring sink {}", sink.name),
                        format!(
                            "type={}, retention_days={:?}, minLogRetentionDays={} — {}.",
                            sink.destination_type,
                            retention,
                            min_days,
                            if below {
                                "FAIL: below minimum retention"
                            } else if retention.is_some() {
                                "PASS"
                            } else {
                                "insufficientEvidence: retention_days omitted"
                            }
                        ),
                        "GET /v2/monitoring/sinks",
                        observed_at,
                    ));
                }
                if unknown_retention {
                    has_undetermined_path = true;
                } else if !sink_failed {
                    has_passing_path = true;
                }
            }
        }
    }

    // 3. App Platform component log_destinations
    if app_provisioned {
        has_passing_path = true;
        for app in &inputs.apps {
            for dest in &app.log_destinations {
                observations.push(obs(
                    format!("app-log-{}-{}-{}", app.id, dest.component_name, dest.name),
                    format!("App {} log destination", app.name),
                    format!(
                        "component={}, destination={}, provider={} — PASS.",
                        dest.component_name, dest.name, dest.provider
                    ),
                    "GET /v2/apps",
                    observed_at,
                ));
            }
        }
    }

    failures.incomplete |= has_undetermined_path;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if has_undetermined_path {
        Outcome::InsufficientEvidence
    } else if has_passing_path {
        Outcome::Passed
    } else {
        Outcome::InsufficientEvidence
    };
    let evaluated_count = inputs
        .insights_log_policies
        .len()
        .saturating_add(inputs.monitoring_sinks.len())
        .saturating_add(app_log_dest_count);

    Evaluation {
        rule,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} external log forwarding configuration(s); {failing} non-compliant."
        ),
        blocking_settings: if missing_min_log_retention {
            vec!["Minimum log retention"]
        } else {
            Vec::new()
        },
    }
}

/// Rule 6: `digitalocean-microvm-tokens-expire`.
pub(super) fn microvm_tokens_expire(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    for (key, err) in [
        ("microvms-error", inputs.microvms_error),
        ("microvm-tokens-error", inputs.microvm_tokens_error),
    ] {
        if let Some(err) = err {
            coverage = coverage.and(!inputs.microvms.is_empty(), err.coverage_reason());
            observations.push(obs(
                key,
                "MicroVMs read status",
                err.describe(PERMS_MICROVM),
                "GET /v2/microvms",
                observed_at,
            ));
        }
    }

    let tokens: Vec<&super::MicroVmToken> = inputs
        .microvms
        .iter()
        .flat_map(|vm| vm.tokens.iter())
        .collect();

    if tokens.is_empty() {
        observations.push(obs(
            "microvm-tokens-none",
            "MicroVM access tokens",
            format!(
                "Observed {} MicroVM(s) and 0 active access tokens.",
                inputs.microvms.len()
            ),
            "GET /v2/microvms",
            observed_at,
        ));
        return Evaluation {
            rule: MICROVM_TOKENS_EXPIRE,
            coverage,
            evaluated: Outcome::NotApplicable,
            evaluated_count: 0,
            failures: Default::default(),
            observations,
            description: format!(
                "Observed {} MicroVM(s) with 0 live access tokens.",
                inputs.microvms.len()
            ),
            blocking_settings: Vec::new(),
        };
    }

    let mut failures = super::Failures::default();
    let mut missing_param = false;
    let mut missing_max_token_lifetime = false;

    for token in &tokens {
        match token.expires_at {
            None => {
                failures.scoped("microvm-token", &token.micro_vm_id, &token.id, &token.name);
                observations.push(obs(
                    format!("microvm-token-{}-{}", token.micro_vm_id, token.id),
                    format!("MicroVM token {}", token.name),
                    format!(
                        "micro_vm_id={}, id={}, created_at={}, expires_at=null — FAIL: non-expiring token.",
                        token.micro_vm_id,
                        token.id,
                        token.created_at.to_rfc3339()
                    ),
                    "GET /v2/microvms/{microvm_id}/access_tokens",
                    observed_at,
                ));
            }
            Some(expires_at) => {
                let lifetime = expires_at.signed_duration_since(token.created_at);
                let lifetime_days = lifetime.num_days().max(0);
                match params.max_microvm_token_lifetime_days {
                    None => {
                        missing_param = true;
                        missing_max_token_lifetime = true;
                        let observed = coverage.state() != CoverageState::Unknown;
                        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
                        observations.push(obs(
                            format!("microvm-token-{}-{}", token.micro_vm_id, token.id),
                            format!("MicroVM token {}", token.name),
                            format!(
                                "micro_vm_id={}, id={}, lifetime={}d — maxMicrovmTokenLifetimeDays is not configured.",
                                token.micro_vm_id, token.id, lifetime_days
                            ),
                            "GET /v2/microvms/{microvm_id}/access_tokens",
                            observed_at,
                        ));
                    }
                    Some(max_days) => match checked_days(observed_at, max_days) {
                        None => {
                            missing_param = true;
                            observations.push(obs(
                                format!("microvm-token-{}-{}", token.micro_vm_id, token.id),
                                format!("MicroVM token {}", token.name),
                                format!(
                                    "micro_vm_id={}, id={} — insufficientEvidence: maxMicrovmTokenLifetimeDays={max_days} out of range.",
                                    token.micro_vm_id, token.id
                                ),
                                "GET /v2/microvms/{microvm_id}/access_tokens",
                                observed_at,
                            ));
                        }
                        Some(limit) => {
                            let exceeds = lifetime > limit;
                            if exceeds {
                                failures.scoped(
                                    "microvm-token",
                                    &token.micro_vm_id,
                                    &token.id,
                                    &token.name,
                                );
                            }
                            observations.push(obs(
                                format!("microvm-token-{}-{}", token.micro_vm_id, token.id),
                                format!("MicroVM token {}", token.name),
                                format!(
                                    "micro_vm_id={}, id={}, lifetime={}d (limit {}d) — {}.",
                                    token.micro_vm_id,
                                    token.id,
                                    lifetime_days,
                                    max_days,
                                    if exceeds {
                                        "FAIL: exceeds limit"
                                    } else {
                                        "PASS"
                                    }
                                ),
                                "GET /v2/microvms/{microvm_id}/access_tokens",
                                observed_at,
                            ));
                        }
                    },
                }
            }
        }
    }

    failures.incomplete |= missing_param;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_param {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        rule: MICROVM_TOKENS_EXPIRE,
        coverage,
        evaluated,
        evaluated_count: tokens.len(),
        failures,
        observations,
        description: format!(
            "Evaluated {} MicroVM access token(s); {failing} non-expiring or over-limit.",
            tokens.len()
        ),
        blocking_settings: if missing_max_token_lifetime {
            vec!["Maximum MicroVM token lifetime"]
        } else {
            Vec::new()
        },
    }
}

/// Whether the team has no Cloud Firewall while a public Droplet runs, or may run: every port is
/// then open unless something else closes it, so "no firewall allows it" shows nothing.
fn open_without_firewall(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
    coverage: &mut Coverage,
    observations: &mut Vec<crate::connector_contract::Observation>,
) -> bool {
    let has_firewall = inputs
        .firewalls
        .iter()
        .any(|fw| !fw.status.eq_ignore_ascii_case("failed"));
    if has_firewall || inputs.firewalls_error.is_some() {
        return false;
    }
    let public = inputs
        .droplets
        .iter()
        .filter(|droplet| is_public_droplet(droplet) && !is_exempt_droplet(droplet, params))
        .count();
    let detail = if public > 0 {
        *coverage = coverage.clone().and(true, CoverageReason::NotInUse);
        format!(
            "{public} active public Droplet(s) run and the team has no active Cloud Firewall, so DigitalOcean filters none of their ports."
        )
    } else if let Some(err) = inputs.droplets_error {
        *coverage = coverage.clone().and(true, err.coverage_reason());
        "The team has no active Cloud Firewall, and the Droplets could not be read, so whether a public Droplet runs without one is unknown."
            .to_owned()
    } else {
        return false;
    };
    observations.push(obs(
        "no-cloud-firewall",
        "No Cloud Firewall",
        detail,
        "GET /v2/droplets",
        observed_at,
    ));
    true
}

fn is_public_droplet(droplet: &super::Droplet) -> bool {
    droplet.status.eq_ignore_ascii_case("active")
        && (droplet.has_public_ipv4 || droplet.has_public_ipv6)
}

fn is_exempt_droplet(droplet: &super::Droplet, params: &Parameters) -> bool {
    params
        .exempt_droplet_ids
        .iter()
        .flatten()
        .any(|id| *id == droplet.id)
        || droplet.tags.iter().any(|tag| {
            let tag = tag.trim().to_ascii_lowercase();
            params
                .exempt_droplet_tags
                .iter()
                .flatten()
                .any(|exempt| *exempt == tag)
        })
}

/// Rule 7: `digitalocean-firewall-no-open-admin-ports`.
pub(super) fn firewall_no_open_admin_ports(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.firewalls_error {
        coverage = coverage.and(!inputs.firewalls.is_empty(), err.coverage_reason());
        observations.push(obs(
            "firewalls-error",
            "Cloud Firewalls listing error",
            err.describe(PERMS_FIREWALL),
            "GET /v2/firewalls",
            observed_at,
        ));
    }
    if !inputs.firewall_attachments_enriched {
        observations.push(obs(
            "firewall-enrichment-note",
            "Attachment enrichment note",
            "droplet:read/tag:read attachment enrichment was not used; all Cloud Firewall inbound rules were evaluated directly using firewall:read."
                .to_owned(),
            "GET /v2/firewalls",
            observed_at,
        ));
    }

    let exempt: BTreeSet<&str> = params
        .exempt_firewall_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut unparseable_ports = false;

    for fw in &inputs.firewalls {
        // A firewall that failed on one Droplet can still be active on others, so its rules count.
        if exempt.contains(fw.id.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let mut violations = Vec::new();
        for rule in &fw.inbound_rules {
            let is_allow = rule
                .action
                .as_deref()
                .is_none_or(|a| a.trim().is_empty() || a.trim().eq_ignore_ascii_case("allow"));
            if !is_allow || !rule.protocol.trim().eq_ignore_ascii_case("tcp") {
                continue;
            }
            if !open_to_internet(&rule.source_addresses) {
                continue;
            }
            let ssh = firewall_ports_cover(&rule.ports, SSH_PORT);
            let rdp = firewall_ports_cover(&rule.ports, RDP_PORT);
            match (ssh, rdp) {
                (Some(true), _) | (_, Some(true)) => {
                    violations.push(format!("tcp/{} from internet", rule.ports));
                }
                (None, _) | (_, None) => {
                    unparseable_ports = true;
                }
                (Some(false), Some(false)) => {}
            }
        }
        if !violations.is_empty() {
            failures.record("firewall", &fw.id, &fw.name);
        }
        observations.push(obs(
            format!("firewall-{}", fw.id),
            format!("Firewall {}", fw.name),
            format!(
                "id={}, status={}, droplets={}, tags=[{}] — {}.",
                fw.id,
                fw.status,
                fw.droplet_ids.len(),
                fw.tags.join(", "),
                if violations.is_empty() {
                    "PASS: no internet-open SSH (22) or RDP (3389) rules".to_owned()
                } else {
                    format!("FAIL: {}", violations.join("; "))
                }
            ),
            "GET /v2/firewalls",
            observed_at,
        ));
    }

    let unfiltered = open_without_firewall(
        inputs,
        params,
        observed_at,
        &mut coverage,
        &mut observations,
    );
    failures.incomplete |= unparseable_ports || unfiltered;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if unparseable_ports || unfiltered {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: FIREWALL_NO_OPEN_ADMIN_PORTS,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} Cloud Firewall(s) for open SSH/RDP; {failing} exposed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 8: `digitalocean-firewall-no-open-sensitive-ports`.
pub(super) fn firewall_no_open_sensitive_ports(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.firewalls_error {
        coverage = coverage.and(!inputs.firewalls.is_empty(), err.coverage_reason());
        observations.push(obs(
            "firewalls-error",
            "Cloud Firewalls listing error",
            err.describe(PERMS_FIREWALL),
            "GET /v2/firewalls",
            observed_at,
        ));
    }

    let Some(sensitive_ports) = params.sensitive_ports.as_deref().filter(|p| !p.is_empty()) else {
        let observed = coverage.state() != CoverageState::Unknown;
        coverage = coverage.and(observed, CoverageReason::SettingNotSet);
        observations.push(obs(
            "param-sensitive-ports",
            "Missing parameter: sensitivePorts",
            "Configure sensitivePorts to audit Cloud Firewalls for internet-exposed database or internal ports."
                .to_owned(),
            "Open Compliance DigitalOcean parameters",
            observed_at,
        ));
        return Evaluation {
            rule: FIREWALL_NO_OPEN_SENSITIVE_PORTS,
            coverage,
            evaluated: Outcome::InsufficientEvidence,
            evaluated_count: inputs.firewalls.len(),
            failures: Default::default(),
            observations,
            description: "sensitivePorts parameter is not configured.".to_owned(),
            blocking_settings: vec!["Sensitive ports"],
        };
    };

    let exempt: BTreeSet<&str> = params
        .exempt_firewall_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut unparseable_ports = false;

    for fw in &inputs.firewalls {
        // A firewall that failed on one Droplet can still be active on others, so its rules count.
        if exempt.contains(fw.id.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let mut violations = Vec::new();
        for rule in &fw.inbound_rules {
            let is_allow = rule
                .action
                .as_deref()
                .is_none_or(|a| a.trim().is_empty() || a.trim().eq_ignore_ascii_case("allow"));
            let proto = rule.protocol.trim().to_ascii_lowercase();
            if !is_allow || !matches!(proto.as_str(), "tcp" | "udp") {
                continue;
            }
            if !open_to_internet(&rule.source_addresses) {
                continue;
            }
            for &port in sensitive_ports {
                match firewall_ports_cover(&rule.ports, port) {
                    Some(true) => {
                        violations.push(format!("{proto}/{} covers port {port}", rule.ports));
                        break;
                    }
                    None => {
                        unparseable_ports = true;
                        break;
                    }
                    Some(false) => {}
                }
            }
        }
        if !violations.is_empty() {
            failures.record("firewall", &fw.id, &fw.name);
        }
        observations.push(obs(
            format!("firewall-{}", fw.id),
            format!("Firewall {}", fw.name),
            format!(
                "id={}, status={}, checked_ports={:?} — {}.",
                fw.id,
                fw.status,
                sensitive_ports,
                if violations.is_empty() {
                    "PASS".to_owned()
                } else {
                    format!("FAIL: {}", violations.join("; "))
                }
            ),
            "GET /v2/firewalls",
            observed_at,
        ));
    }

    let unfiltered = open_without_firewall(
        inputs,
        params,
        observed_at,
        &mut coverage,
        &mut observations,
    );
    failures.incomplete |= unparseable_ports || unfiltered;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if unparseable_ports || unfiltered {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: FIREWALL_NO_OPEN_SENSITIVE_PORTS,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} Cloud Firewall(s) for sensitive ports; {failing} exposed."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 9: `digitalocean-droplets-have-firewall`.
pub(super) fn droplets_have_firewall(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.droplets.is_empty() || !inputs.firewalls.is_empty();
    if let Some(err) = inputs.droplets_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "droplets-error",
            "Droplets listing error",
            err.describe(PERMS_DROPLET_FIREWALL),
            "GET /v2/droplets",
            observed_at,
        ));
    }
    if let Some(err) = inputs.firewalls_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "firewalls-error",
            "Firewalls listing error",
            err.describe(PERMS_DROPLET_FIREWALL),
            "GET /v2/firewalls",
            observed_at,
        ));
    }

    let succeeded_fws: Vec<&super::Firewall> = inputs
        .firewalls
        .iter()
        .filter(|fw| fw.status.eq_ignore_ascii_case("succeeded"))
        .collect();

    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();

    for droplet in &inputs.droplets {
        if !is_public_droplet(droplet) || is_exempt_droplet(droplet, params) {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let droplet_tags_lower: BTreeSet<String> = droplet
            .tags
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let matched: Vec<&str> = succeeded_fws
            .iter()
            .filter(|fw| {
                fw.droplet_ids.contains(&droplet.id)
                    || fw
                        .tags
                        .iter()
                        .any(|t| droplet_tags_lower.contains(&t.trim().to_ascii_lowercase()))
            })
            .map(|fw| fw.id.as_str())
            .collect();
        if matched.is_empty() {
            failures.record("droplet", &droplet.id.to_string(), &droplet.name);
        }
        observations.push(obs(
            format!("droplet-{}", droplet.id),
            format!("Droplet {}", droplet.name),
            format!(
                "id={}, region={}, public_v4={}, public_v6={}, matched_firewalls=[{}] — {}.",
                droplet.id,
                droplet.region,
                droplet.has_public_ipv4,
                droplet.has_public_ipv6,
                matched.join(", "),
                if matched.is_empty() {
                    "FAIL: no succeeded Cloud Firewall applied"
                } else {
                    "PASS"
                }
            ),
            "GET /v2/droplets",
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
        rule: DROPLETS_HAVE_FIREWALL,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} active public-facing Droplet(s); {failing} unprotected."
        ),
        blocking_settings: Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberTagMatch {
    MatchesProd,
    KnownNonProd,
    Unresolved,
}

fn strip_urn_prefix<'a>(urn: &'a str, prefix: &str) -> Option<&'a str> {
    let head = urn.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        urn.get(prefix.len()..).map(str::trim)
    } else {
        None
    }
}

/// Rule 10: `digitalocean-vpc-custom-isolation`.
pub(super) fn vpc_custom_isolation(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    let observed_any = !inputs.vpcs.is_empty();
    if let Some(err) = inputs.vpcs_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "vpcs-error",
            "VPCs listing error",
            err.describe(PERMS_VPC_ISOLATION),
            "GET /v2/vpcs",
            observed_at,
        ));
    }
    if let Some(err) = inputs.vpc_members_error {
        coverage = coverage.and(observed_any, err.coverage_reason());
        observations.push(obs(
            "vpc-members-error",
            "VPC members listing error",
            err.describe(PERMS_VPC_ISOLATION),
            "GET /v2/vpcs/{vpc_id}/members",
            observed_at,
        ));
    }

    let in_scope_regions: BTreeSet<&str> = params
        .in_scope_regions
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

    let mut evaluated_members = 0_usize;
    let mut failures = super::Failures::default();
    let mut unresolved_default_members = 0_usize;
    let mut saw_droplet_member = false;
    let mut saw_db_member = false;
    let mut saw_doks_member = false;
    let mut saw_lb_member = false;

    let is_prod_tag =
        |tag: &str| -> bool { prod_tags.contains(tag.trim().to_ascii_lowercase().as_str()) };
    let has_prod_tag = |tags: &[String]| -> bool { tags.iter().any(|t| is_prod_tag(t)) };

    // `GET /v2/vpcs/{vpc_id}/members` returns `{ name, urn, created_at }` without `tags`
    // (DO OpenAPI v2 `components.schemas.vpc_member`: https://docs.digitalocean.com/reference/api/reference/openapi.json).
    // Resolve tags case-insensitively from enriched member tags and collected Droplet, Database,
    // DOKS, and Load Balancer (`tag` / `droplet_ids`) lists; return `Unresolved` when a member
    // cannot be classified against `productionTags`.
    let classify_member = |member: &super::VpcMember| -> MemberTagMatch {
        if has_prod_tag(&member.tags) {
            return MemberTagMatch::MatchesProd;
        }
        let urn = member.urn.trim();
        if let Some(id_str) = strip_urn_prefix(urn, "do:droplet:") {
            if let Ok(id) = id_str.parse::<u64>()
                && let Some(d) = inputs.droplets.iter().find(|d| d.id == id)
            {
                return if has_prod_tag(&d.tags) {
                    MemberTagMatch::MatchesProd
                } else {
                    MemberTagMatch::KnownNonProd
                };
            }
            if !member.tags.is_empty() {
                MemberTagMatch::KnownNonProd
            } else {
                MemberTagMatch::Unresolved
            }
        } else if let Some(id) = strip_urn_prefix(urn, "do:dbaas:") {
            if let Some(db) = inputs
                .databases
                .iter()
                .find(|db| db.id.eq_ignore_ascii_case(id))
            {
                return if has_prod_tag(&db.tags) {
                    MemberTagMatch::MatchesProd
                } else {
                    MemberTagMatch::KnownNonProd
                };
            }
            if !member.tags.is_empty() {
                MemberTagMatch::KnownNonProd
            } else {
                MemberTagMatch::Unresolved
            }
        } else if let Some(id) = strip_urn_prefix(urn, "do:kubernetes:") {
            if let Some(c) = inputs
                .doks_clusters
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(id))
            {
                return if has_prod_tag(&c.tags) {
                    MemberTagMatch::MatchesProd
                } else {
                    MemberTagMatch::KnownNonProd
                };
            }
            if !member.tags.is_empty() {
                MemberTagMatch::KnownNonProd
            } else {
                MemberTagMatch::Unresolved
            }
        } else if let Some(id) = strip_urn_prefix(urn, "do:loadbalancer:") {
            if let Some(lb) = inputs
                .load_balancers
                .iter()
                .find(|lb| lb.id.eq_ignore_ascii_case(id))
            {
                if lb.tag.as_deref().is_some_and(is_prod_tag) {
                    return MemberTagMatch::MatchesProd;
                }
                if !lb.droplet_ids.is_empty() {
                    let mut all_found = true;
                    for droplet_id in &lb.droplet_ids {
                        if let Some(d) = inputs.droplets.iter().find(|d| d.id == *droplet_id) {
                            if has_prod_tag(&d.tags) {
                                return MemberTagMatch::MatchesProd;
                            }
                        } else {
                            all_found = false;
                        }
                    }
                    return if all_found {
                        MemberTagMatch::KnownNonProd
                    } else {
                        MemberTagMatch::Unresolved
                    };
                }
                if lb.tag.as_deref().is_some_and(|t| !t.trim().is_empty()) {
                    return MemberTagMatch::KnownNonProd;
                }
            }
            if !member.tags.is_empty() {
                MemberTagMatch::KnownNonProd
            } else {
                MemberTagMatch::Unresolved
            }
        } else if !member.tags.is_empty() {
            MemberTagMatch::KnownNonProd
        } else {
            MemberTagMatch::Unresolved
        }
    };

    for vpc in &inputs.vpcs {
        if !in_scope_regions.is_empty()
            && !in_scope_regions.contains(vpc.region.trim().to_ascii_lowercase().as_str())
        {
            continue;
        }
        for member in &vpc.members {
            let urn = member.urn.trim();
            if strip_urn_prefix(urn, "do:droplet:").is_some() {
                saw_droplet_member = true;
            } else if strip_urn_prefix(urn, "do:dbaas:").is_some() {
                saw_db_member = true;
            } else if strip_urn_prefix(urn, "do:kubernetes:").is_some() {
                saw_doks_member = true;
            } else if let Some(lb_id) = strip_urn_prefix(urn, "do:loadbalancer:") {
                saw_lb_member = true;
                if inputs
                    .load_balancers
                    .iter()
                    .any(|lb| lb.id.eq_ignore_ascii_case(lb_id) && !lb.droplet_ids.is_empty())
                {
                    saw_droplet_member = true;
                }
            }
        }
        let mut matching_members: Vec<&super::VpcMember> = Vec::new();
        let mut unresolved_members: Vec<&super::VpcMember> = Vec::new();
        for member in &vpc.members {
            if prod_tags.is_empty() {
                matching_members.push(member);
            } else {
                match classify_member(member) {
                    MemberTagMatch::MatchesProd => matching_members.push(member),
                    MemberTagMatch::KnownNonProd => {}
                    MemberTagMatch::Unresolved => unresolved_members.push(member),
                }
            }
        }
        evaluated_members = evaluated_members.saturating_add(matching_members.len());
        let in_default = vpc.is_default && !matching_members.is_empty();
        if in_default {
            for member in &matching_members {
                failures.record("vpc-member", &member.urn, &member.name);
            }
        }
        if vpc.is_default && !unresolved_members.is_empty() {
            unresolved_default_members =
                unresolved_default_members.saturating_add(unresolved_members.len());
            let sample: Vec<&str> = unresolved_members
                .iter()
                .take(10)
                .map(|m| m.urn.as_str())
                .collect();
            let extra = unresolved_members.len().saturating_sub(sample.len());
            let urn_summary = if extra > 0 {
                format!("{} (+{extra} more)", sample.join(", "))
            } else {
                sample.join(", ")
            };
            observations.push(obs(
                format!("vpc-unresolved-members-{}", vpc.id),
                format!("Unresolved default-VPC members in {}", vpc.name),
                format!(
                    "id={}, region={}, unresolved_members={} [{}] — undetermined (insufficientEvidence): member URN(s) carry no resolvable tags under productionTags and cannot be certified as non-production.",
                    vpc.id,
                    vpc.region,
                    unresolved_members.len(),
                    urn_summary
                ),
                "GET /v2/vpcs/{vpc_id}/members",
                observed_at,
            ));
        }
        let status_note = if in_default {
            "FAIL: in-scope workloads reside in default VPC"
        } else if vpc.is_default && !unresolved_members.is_empty() {
            "undetermined: default VPC holds members unresolvable under productionTags"
        } else {
            "PASS"
        };
        observations.push(obs(
            format!("vpc-{}", vpc.id),
            format!("VPC {}", vpc.name),
            format!(
                "id={}, region={}, default={}, in_scope_members={} — {status_note}.",
                vpc.id,
                vpc.region,
                vpc.is_default,
                matching_members.len()
            ),
            "GET /v2/vpcs",
            observed_at,
        ));
    }

    // When `productionTags` filters members, record coverage gaps if any underlying resource
    // listing needed to resolve member tags failed.
    if !prod_tags.is_empty() {
        for (needed, err, key, label, source, scopes) in [
            (
                saw_droplet_member,
                inputs.droplets_error,
                "vpc-droplets-tags-error",
                "Droplet tag enrichment error",
                "GET /v2/droplets",
                &["droplet:read"][..],
            ),
            (
                saw_db_member,
                inputs.databases_error,
                "vpc-databases-tags-error",
                "Database tag enrichment error",
                "GET /v2/databases",
                &["database:read"][..],
            ),
            (
                saw_doks_member,
                inputs.doks_error,
                "vpc-doks-tags-error",
                "DOKS tag enrichment error",
                "GET /v2/kubernetes/clusters",
                &["kubernetes:read"][..],
            ),
            (
                saw_lb_member,
                inputs.load_balancers_error,
                "vpc-load-balancers-tags-error",
                "Load Balancer tag enrichment error",
                "GET /v2/load_balancers",
                &["load_balancer:read"][..],
            ),
        ] {
            if needed && let Some(err) = err {
                coverage = coverage.and(observed_any, err.coverage_reason());
                observations.push(obs(key, label, err.describe(scopes), source, observed_at));
            }
        }
    }

    failures.incomplete |= unresolved_default_members > 0;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if unresolved_default_members > 0 {
        Outcome::InsufficientEvidence
    } else if evaluated_members == 0 {
        observations.push(obs(
            "vpc-no-workloads",
            "No in-scope VPC workloads observed",
            "No VPCs or in-scope workload members were returned to evaluate VPC isolation."
                .to_owned(),
            "GET /v2/vpcs",
            observed_at,
        ));
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    let description = if unresolved_default_members > 0 {
        format!(
            "Evaluated {evaluated_members} in-scope VPC workload(s); {failing} in default VPC(s); {unresolved_default_members} default-VPC member(s) could not be resolved against productionTags."
        )
    } else {
        format!(
            "Evaluated {evaluated_members} in-scope VPC workload(s); {failing} in default VPC(s)."
        )
    };
    Evaluation {
        rule: VPC_CUSTOM_ISOLATION,
        coverage,
        evaluated,
        evaluated_count: evaluated_members,
        failures,
        observations,
        description,
        blocking_settings: Vec::new(),
    }
}

fn is_https_protocol(proto: &str) -> bool {
    matches!(
        proto.trim().to_ascii_lowercase().as_str(),
        "https" | "http2" | "http3"
    )
}

/// Rule 11: `digitalocean-lb-https-and-redirect`.
pub(super) fn lb_https_and_redirect(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.load_balancers_error {
        coverage = coverage.and(!inputs.load_balancers.is_empty(), err.coverage_reason());
        observations.push(obs(
            "lbs-error",
            "Load Balancers listing error",
            err.describe(PERMS_LOAD_BALANCER),
            "GET /v2/load_balancers",
            observed_at,
        ));
    }

    let exempt: BTreeSet<&str> = params
        .exempt_load_balancer_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut https_unknown = false;

    // DO OpenAPI v2 (`components.schemas.load_balancer`) defaults `type` to `REGIONAL` and
    // `network` to `EXTERNAL`, with `forwarding_rules[].entry_protocol` in
    // `http|https|http2|http3|tcp|udp`.
    // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
    for lb in &inputs.load_balancers {
        let external = lb.network.trim().is_empty() || lb.network.eq_ignore_ascii_case("EXTERNAL");
        let effective_type = if lb.lb_type.trim().is_empty() {
            "REGIONAL"
        } else {
            lb.lb_type.trim()
        };
        let http_capable_lb = effective_type.eq_ignore_ascii_case("REGIONAL")
            || effective_type.eq_ignore_ascii_case("GLOBAL");
        if !external
            || !http_capable_lb
            || exempt.contains(lb.id.trim().to_ascii_lowercase().as_str())
        {
            continue;
        }
        let http_family_rules: Vec<&super::LbForwardingRule> = lb
            .forwarding_rules
            .iter()
            .filter(|r| {
                r.entry_protocol.trim().eq_ignore_ascii_case("http")
                    || is_https_protocol(&r.entry_protocol)
            })
            .collect();
        // A load balancer that only forwards TCP or UDP has no HTTP or HTTPS listener to judge.
        // With port 443 open, what stands behind it can redirect; with port 80 alone it cannot.
        if http_family_rules.is_empty() {
            let forwards = |port| {
                lb.forwarding_rules.iter().any(|r| {
                    r.entry_port == port && r.entry_protocol.trim().eq_ignore_ascii_case("tcp")
                })
            };
            let undecided = if lb.forwarding_rules.is_empty() {
                Some(
                    "DigitalOcean lists no forwarding rule for it, so whether visitors reach HTTPS is unknown",
                )
            } else if forwards(HTTP_PORT) && !forwards(HTTPS_PORT) {
                Some(
                    "forwards port 80 as TCP and not port 443, so whether visitors reach HTTPS is unknown",
                )
            } else {
                None
            };
            if undecided.is_some() {
                https_unknown = true;
                failures.incomplete = true;
                coverage = coverage.and(true, CoverageReason::NotStated);
            }
            observations.push(obs(
                format!("lb-{}", lb.id),
                format!("Load Balancer {}", lb.name),
                format!(
                    "id={}, type={}, network={} — {}.",
                    lb.id,
                    effective_type,
                    lb.network,
                    undecided.map_or_else(
                        || "NOT JUDGED: forwards only TCP or UDP, so HTTPS is up to what stands behind it".to_owned(),
                        |reason| format!("UNKNOWN: {reason}"),
                    )
                ),
                "GET /v2/load_balancers",
                observed_at,
            ));
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        let https_rules: Vec<&super::LbForwardingRule> = http_family_rules
            .iter()
            .copied()
            .filter(|r| is_https_protocol(&r.entry_protocol))
            .collect();
        let has_https = !https_rules.is_empty();
        let all_https_configured = https_rules.iter().all(|r| {
            r.tls_passthrough
                || r.certificate_id
                    .as_deref()
                    .is_some_and(|c| !c.trim().is_empty())
        });
        let has_http = http_family_rules
            .iter()
            .any(|r| r.entry_protocol.trim().eq_ignore_ascii_case("http"));
        let ok = has_https && all_https_configured && (!has_http || lb.redirect_http_to_https);
        if !ok {
            failures.record("load-balancer", &lb.id, &lb.name);
        }
        observations.push(obs(
            format!("lb-{}", lb.id),
            format!("Load Balancer {}", lb.name),
            format!(
                "id={}, type={}, network={}, has_tls={}, all_https_configured={}, has_http={}, redirect_http_to_https={} — {}.",
                lb.id,
                effective_type,
                lb.network,
                has_https,
                all_https_configured,
                has_http,
                lb.redirect_http_to_https,
                if ok {
                    "PASS"
                } else {
                    "FAIL: missing TLS listener, unconfigured HTTPS listener, or HTTP-to-HTTPS redirect"
                }
            ),
            "GET /v2/load_balancers",
            observed_at,
        ));
    }

    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if https_unknown {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: LB_HTTPS_AND_REDIRECT,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} external HTTP/HTTPS Load Balancer(s); {failing} non-compliant."
        ),
        blocking_settings: Vec::new(),
    }
}

/// Rule 12: `digitalocean-lb-strong-tls-cipher-policy`.
pub(super) fn lb_strong_tls_cipher_policy(
    inputs: &Inputs,
    params: &Parameters,
    observed_at: DateTime<Utc>,
) -> Evaluation {
    let mut coverage = Coverage::complete();
    let mut observations = Vec::new();
    if let Some(err) = inputs.load_balancers_error {
        coverage = coverage.and(!inputs.load_balancers.is_empty(), err.coverage_reason());
        observations.push(obs(
            "lbs-error",
            "Load Balancers listing error",
            err.describe(PERMS_LOAD_BALANCER),
            "GET /v2/load_balancers",
            observed_at,
        ));
    }

    let exempt: BTreeSet<&str> = params
        .exempt_load_balancer_ids
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let mut evaluated_count = 0_usize;
    let mut failures = super::Failures::default();
    let mut missing_policy = false;

    for lb in &inputs.load_balancers {
        if exempt.contains(lb.id.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        let terminates_tls = lb
            .forwarding_rules
            .iter()
            .any(|r| is_https_protocol(&r.entry_protocol) && !r.tls_passthrough);
        if !terminates_tls {
            continue;
        }
        evaluated_count = evaluated_count.saturating_add(1);
        match lb
            .tls_cipher_policy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(policy) if policy.eq_ignore_ascii_case("STRONG") => {
                observations.push(obs(
                    format!("lb-cipher-{}", lb.id),
                    format!("Load Balancer {}", lb.name),
                    format!("id={}, tls_cipher_policy=STRONG — PASS.", lb.id),
                    "GET /v2/load_balancers",
                    observed_at,
                ));
            }
            Some(policy) if policy.eq_ignore_ascii_case("DEFAULT") => {
                failures.record("load-balancer", &lb.id, &lb.name);
                observations.push(obs(
                    format!("lb-cipher-{}", lb.id),
                    format!("Load Balancer {}", lb.name),
                    format!(
                        "id={}, tls_cipher_policy=DEFAULT — FAIL: STRONG policy expected.",
                        lb.id
                    ),
                    "GET /v2/load_balancers",
                    observed_at,
                ));
            }
            other => {
                missing_policy = true;
                observations.push(obs(
                    format!("lb-cipher-{}", lb.id),
                    format!("Load Balancer {}", lb.name),
                    format!(
                        "id={}, tls_cipher_policy={other:?} — absent or unrecognized.",
                        lb.id
                    ),
                    "GET /v2/load_balancers",
                    observed_at,
                ));
            }
        }
    }

    failures.incomplete |= missing_policy;
    let failing = failures.count;
    let evaluated = if failing > 0 {
        Outcome::Failed
    } else if missing_policy {
        Outcome::InsufficientEvidence
    } else {
        passed_unless_empty(evaluated_count)
    };
    Evaluation {
        rule: LB_STRONG_TLS_CIPHER_POLICY,
        coverage,
        evaluated,
        evaluated_count,
        failures,
        observations,
        description: format!(
            "Evaluated {evaluated_count} TLS-terminating Load Balancer(s); {failing} using DEFAULT policy."
        ),
        blocking_settings: Vec::new(),
    }
}
