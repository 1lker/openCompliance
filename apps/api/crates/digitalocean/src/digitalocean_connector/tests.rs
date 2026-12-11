//! Comprehensive unit tests for the DigitalOcean read-only connector:
//! - Pass, Fail, and InsufficientEvidence (missing scope naming exact scopes, paid-plan/invite-only
//!   gates, pagination/rate-limit gaps, and unset parameters) for ALL 32 automated rules
//! - Offline replay verification (`Receipt::replay()` AND `portable::Bundle::replay(rules::RULES)`)
//! - Secret redaction across `Debug`, `Display`, receipts, observations, and `tracing` logs
//! - Multi-page pagination (`links.pages.next` and `page_token`), SSRF protection, 429 retries,
//!   401 vs 403 vs 402 classification, and `Config::load_with` validation.

use std::{
    collections::BTreeSet,
    io,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TOKEN_FILE_SETTING, TokenSeal, WORKSPACE_SETTING,
    client::{AccessToken, DigitaloceanClient, request_deadline},
    rules::*,
    test_support::{
        CANARY_APP_ENV_VALUE, CANARY_DB_PASSWORD, CANARY_MONITORING_PASSWORD, FakeDigitalocean,
        Page, TOKEN, dsa_ssh_public_key, full_parameters, passing_inputs, rsa_ssh_public_key,
        token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome, Provider, RuleIdentity, Target, health::HealthState, portable,
    },
    server_secret::EncryptionSecret,
};

fn eval(rule: RuleIdentity, inputs: &Inputs) -> crate::connector_contract::CheckResult {
    let finished = inputs.observed_at;
    let started = finished - Duration::seconds(2);
    evaluate_one("northwind", rule, inputs, started, finished)
}

fn assert_replayable(result: &crate::connector_contract::CheckResult) {
    let bundle = portable::export("northwind", result).expect("export connector bundle");
    let verified = bundle
        .replay(RULES.iter().copied())
        .expect("portable Bundle::replay must succeed");
    assert_eq!(verified.outcome, result.outcome());
}

fn assert_missing_scope_names(
    result: &crate::connector_contract::CheckResult,
    expected_scope: &str,
) {
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(
        result
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission),
        "expected MissingPermission for {}, got {:?}",
        result.collection().rule.id,
        result.collection().coverage.reasons()
    );
    let combined: String = result
        .observations()
        .iter()
        .map(|o| o.detail.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined.contains(expected_scope),
        "expected observation to name scope '{expected_scope}' for {}, got: {combined}",
        result.collection().rule.id
    );
    assert_replayable(result);
}

// ============================================================================
// 1. Catalog, rule identity, and least-privilege scope invariants
// ============================================================================

#[test]
fn catalog_and_rules_ship_exact_32_automated_rules_without_forbidden_scopes() {
    assert_eq!(RULES.len(), 32);
    assert_eq!(CATALOG.len(), 32);
    assert_eq!(V1_RULES.len(), 11);

    let bumped_v2 = [
        "digitalocean-log-export-configured",
        "digitalocean-database-supported-version",
        "digitalocean-database-backups-present",
        "digitalocean-database-high-availability",
        "digitalocean-database-logsink-and-audit-logging",
        "digitalocean-doks-supported-version-and-auto-upgrade",
        "digitalocean-doks-network-isolation-and-control-plane-firewall",
        "digitalocean-doks-sso-enforced",
        "digitalocean-droplet-backups-enabled",
        "digitalocean-monitoring-alert-policies-active",
        "digitalocean-cspm-no-critical-high-findings",
    ];
    let manual_only = [
        "digitalocean-team-secure-sign-in-and-mfa",
        "digitalocean-team-sso-enforced",
        "digitalocean-team-members-and-roles-reviewed",
        "digitalocean-leavers-removed",
        "digitalocean-personal-access-tokens-reviewed",
        "digitalocean-security-history-reviewed",
    ];
    let forbidden_scopes = [
        "api:read",
        "api:write",
        "secret:read",
        "database:view_credentials",
        "kubernetes:access_cluster",
        "function:admin",
        "genai:read",
    ];

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    let mut v2_count = 0_usize;
    let mut v1_only_count = 0_usize;
    for (rule, cat) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(cat.rule, *rule);
        assert_eq!(rule.provider, Provider::Digitalocean);
        assert!(rule.record_addressed);
        assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
        assert!(
            prefixes.insert(rule.check_prefix),
            "duplicate check_prefix {}",
            rule.check_prefix
        );
        assert!(
            !manual_only.contains(&rule.id),
            "manual-only rule {} must not be shipped",
            rule.id
        );
        for &perm in rule.permissions {
            assert!(
                !forbidden_scopes.contains(&perm),
                "forbidden scope {perm} found on {}",
                rule.id
            );
        }
        assert!(!cat.resource_scope.is_empty());
        assert!(!cat.how_to_fix.is_empty());
        if bumped_v2.contains(&rule.id) {
            v2_count += 1;
            assert_eq!(rule.version, format!("{}@2", rule.id));
            assert_eq!(cat.versions.len(), 2);
            assert_eq!(cat.versions[0].version, format!("{}@2", rule.id));
            assert_eq!(cat.versions[1].version, format!("{}@1", rule.id));
        } else {
            v1_only_count += 1;
            assert_eq!(rule.version, format!("{}@1", rule.id));
            assert_eq!(cat.versions.len(), 1);
            assert_eq!(cat.versions[0].version, rule.version);
        }
    }
    assert_eq!(v2_count, 11);
    assert_eq!(v1_only_count, 21);

    // Every V1_RULES entry preserves exact @1 metadata and replays offline via RULES + V1_RULES.
    let now = Utc::now();
    let all_replayable: Vec<RuleIdentity> = RULES.iter().chain(V1_RULES.iter()).copied().collect();
    let mut v1_ids = BTreeSet::new();
    for &v1 in V1_RULES {
        assert!(v1_ids.insert(v1.id), "duplicate v1 rule id {}", v1.id);
        assert!(bumped_v2.contains(&v1.id));
        assert_eq!(v1.provider, Provider::Digitalocean);
        assert!(v1.record_addressed);
        assert_eq!(v1.version, format!("{}@1", v1.id));
        let active = RULES
            .iter()
            .find(|r| r.id == v1.id)
            .expect("v1 rule must exist in active RULES");
        assert_eq!(v1.check_prefix, active.check_prefix);
        assert_eq!(v1.permissions, active.permissions);

        let collection = Collection {
            rule: v1,
            target: Target {
                id: "team-northwind-1".to_owned(),
                name: "Northwind Cloud Team".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec!["team-northwind-1".to_owned()],
                window_from: None,
                as_of: now,
                collector_version: COLLECTOR_VERSION,
                started_at: now - Duration::seconds(1),
                finished_at: now,
            },
            coverage: Coverage::complete(),
        };
        let result = CheckResult::new(
            collection,
            Outcome::Passed,
            vec![Observation {
                key: "historical-v1".to_owned(),
                label: "Historical v1 observation".to_owned(),
                detail: "Recorded under @1".to_owned(),
                source: "DigitalOcean API v2".to_owned(),
                observed_at: now,
            }],
            "Historical @1 verdict".to_owned(),
        );
        let bundle = portable::export("northwind", &result).expect("export v1 bundle");
        let verified = bundle
            .replay(all_replayable.iter().copied())
            .expect("v1 bundle must replay offline");
        assert_eq!(verified.outcome, Outcome::Passed);
    }
    assert_eq!(v1_ids.len(), bumped_v2.len());

    // Fixed parameter names in CATALOG resource_scope (F-15)
    let db_ha_cat = CATALOG
        .iter()
        .find(|c| c.rule.id == DATABASE_HIGH_AVAILABILITY.id)
        .expect("DATABASE_HIGH_AVAILABILITY catalog entry");
    assert!(
        db_ha_cat
            .resource_scope
            .contains("productionDatabaseClusterIds")
    );
    assert!(!db_ha_cat.resource_scope.contains("productionClusterIds"));

    let doks_ha_cat = CATALOG
        .iter()
        .find(|c| c.rule.id == DOKS_HA_AND_SURGE_UPGRADE.id)
        .expect("DOKS_HA_AND_SURGE_UPGRADE catalog entry");
    assert!(
        doks_ha_cat
            .resource_scope
            .contains("productionDoksClusterIds")
    );
    assert!(!doks_ha_cat.resource_scope.contains("productionClusterIds"));

    for &(scope, purpose) in SCOPE_PURPOSES {
        assert!(!forbidden_scopes.contains(&scope));
        assert!(!purpose.is_empty());
    }
}

// ============================================================================
// 2. All 32 rules: Pass, Fail, and InsufficientEvidence (scope / plan / gap)
// ============================================================================

#[test]
fn all_32_rules_pass_and_replay_offline_on_compliant_fixture() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.assessments.len(), 32);
    assert_eq!(receipt.replay(), receipt);

    // JSON round-trip replay verification
    let encoded = serde_json::to_string(&receipt).expect("serialize receipt");
    let decoded: Receipt = serde_json::from_str(&encoded).expect("deserialize receipt");
    assert_eq!(decoded.replay(), decoded);

    let results = evaluate_all("northwind", &inputs, now - Duration::seconds(5), now);
    assert_eq!(results.len(), 32);
    for (res, assessment) in results.iter().zip(receipt.assessments.iter()) {
        assert_eq!(
            res.outcome(),
            Outcome::Passed,
            "rule {} expected Passed, got {:?}: {}",
            res.collection().rule.id,
            res.outcome(),
            res.description()
        );
        assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
        assert_eq!(assessment.outcome, RuleOutcome::Passed);
        assert_replayable(res);
    }
}

#[test]
fn rule_01_spaces_keys_least_privilege() {
    let now = Utc::now();
    let mut inputs = passing_inputs(now);
    assert_eq!(
        eval(SPACES_KEYS_LEAST_PRIVILEGE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: unapproved fullaccess key
    inputs.spaces_keys.push(SpacesKey {
        access_key: "DO00BADKEY".to_owned(),
        name: "rogue-fullaccess".to_owned(),
        created_at: Some(now - Duration::days(2)),
        grants: vec![SpacesKeyGrant {
            bucket: String::new(),
            permission: "fullaccess".to_owned(),
        }],
    });
    let fail = eval(SPACES_KEYS_LEAST_PRIVILEGE, &inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.spaces_keys.clear();
    missing.spaces_keys_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(SPACES_KEYS_LEAST_PRIVILEGE, &missing),
        "spaces_key:read",
    );

    // InsufficientEvidence: pagination gap
    let mut gap = passing_inputs(now);
    gap.spaces_keys_error = Some(SourceError::PaginationGap);
    let res = eval(SPACES_KEYS_LEAST_PRIVILEGE, &gap);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );
    assert_replayable(&res);
}

#[test]
fn rule_02_spaces_keys_rotated() {
    let now = Utc::now();
    let mut inputs = passing_inputs(now);
    assert_eq!(
        eval(SPACES_KEYS_ROTATED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: key older than 90 days
    inputs.spaces_keys[0].created_at = Some(now - Duration::days(120));
    let fail = eval(SPACES_KEYS_ROTATED, &inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: unset parameter
    let mut unset = passing_inputs(now);
    unset.parameters.max_spaces_key_age_days = None;
    let res = eval(SPACES_KEYS_ROTATED, &unset);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_replayable(&res);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.spaces_keys.clear();
    missing.spaces_keys_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(SPACES_KEYS_ROTATED, &missing), "spaces_key:read");
}

#[test]
fn rule_03_ssh_keys_strong_algorithms() {
    let now = Utc::now();
    let mut inputs = passing_inputs(now);
    assert_eq!(
        eval(SSH_KEYS_STRONG_ALGORITHMS, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: weak RSA 1024-bit key
    inputs.ssh_keys.push(SshKey {
        id: 103,
        name: "weak-rsa".to_owned(),
        fingerprint: "aa:bb:cc:dd:ee:03".to_owned(),
        public_key: rsa_ssh_public_key(1024),
    });
    let fail_rsa = eval(SSH_KEYS_STRONG_ALGORITHMS, &inputs);
    assert_eq!(fail_rsa.outcome(), Outcome::Failed);
    assert_replayable(&fail_rsa);

    // Fail: deprecated DSA key
    let mut dsa_inputs = passing_inputs(now);
    dsa_inputs.ssh_keys.push(SshKey {
        id: 104,
        name: "legacy-dsa".to_owned(),
        fingerprint: "aa:bb:cc:dd:ee:04".to_owned(),
        public_key: dsa_ssh_public_key(),
    });
    assert_eq!(
        eval(SSH_KEYS_STRONG_ALGORITHMS, &dsa_inputs).outcome(),
        Outcome::Failed
    );

    // InsufficientEvidence: minRsaKeyBits unset while ssh-rsa key exists
    let mut unset = passing_inputs(now);
    unset.parameters.min_rsa_key_bits = None;
    let res = eval(SSH_KEYS_STRONG_ALGORITHMS, &unset);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_replayable(&res);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.ssh_keys.clear();
    missing.ssh_keys_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(SSH_KEYS_STRONG_ALGORITHMS, &missing), "ssh_key:read");
}

#[test]
fn rule_04_ssh_keys_approved_inventory() {
    let now = Utc::now();
    let mut inputs = passing_inputs(now);
    assert_eq!(
        eval(SSH_KEYS_APPROVED_INVENTORY, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: unapproved fingerprint
    inputs.ssh_keys.push(SshKey {
        id: 199,
        name: "orphaned-leaver".to_owned(),
        fingerprint: "ff:ff:ff:ff:ff:99".to_owned(),
        public_key: rsa_ssh_public_key(4096),
    });
    let fail = eval(SSH_KEYS_APPROVED_INVENTORY, &inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: parameter unset
    let mut unset = passing_inputs(now);
    unset.parameters.approved_ssh_key_fingerprints = None;
    assert_eq!(
        eval(SSH_KEYS_APPROVED_INVENTORY, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: rate limit
    let mut rl = passing_inputs(now);
    rl.ssh_keys_error = Some(SourceError::RateLimited);
    let res = eval(SSH_KEYS_APPROVED_INVENTORY, &rl);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );
    assert_replayable(&res);
}

#[test]
fn rule_05_log_export_configured() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(LOG_EXPORT_CONFIGURED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: Monitoring sink retention below minLogRetentionDays
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.monitoring_sinks[0].retention_days = Some(7);
    let fail = eval(LOG_EXPORT_CONFIGURED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): zero paid log forwarding provisioned — NEVER Fail!
    let mut unpaid = passing_inputs(now);
    unpaid.insights_log_destinations.clear();
    unpaid.insights_log_policies.clear();
    unpaid.monitoring_sinks.clear();
    unpaid.apps[0].log_destinations.clear();
    let res = eval(LOG_EXPORT_CONFIGURED, &unpaid);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing scope
    let mut missing = unpaid.clone();
    missing.monitoring_sinks_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(LOG_EXPORT_CONFIGURED, &missing), "monitoring:read");
}

#[test]
fn rule_06_microvm_tokens_expire() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(MICROVM_TOKENS_EXPIRE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: non-expiring token (expires_at = None)
    let mut non_exp = passing_inputs(now);
    non_exp.microvms[0].tokens[0].expires_at = None;
    let fail = eval(MICROVM_TOKENS_EXPIRE, &non_exp);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): free trial / plan gate — NEVER Fail!
    let mut trial = passing_inputs(now);
    trial.microvms.clear();
    trial.microvms_error = Some(SourceError::PlanNotIncluded);
    let res = eval(MICROVM_TOKENS_EXPIRE, &trial);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.microvms.clear();
    missing.microvms_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(MICROVM_TOKENS_EXPIRE, &missing), "microvm:read");
}

#[test]
fn rule_07_firewall_no_open_admin_ports() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: SSH port 22 open to 0.0.0.0/0 (with omitted action defaulting to allow)
    let mut fail_ssh = passing_inputs(now);
    fail_ssh.firewalls[0]
        .inbound_rules
        .push(FirewallInboundRule {
            protocol: "tcp".to_owned(),
            ports: "22".to_owned(),
            action: None,
            source_addresses: vec!["0.0.0.0/0".to_owned()],
        });
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &fail_ssh).outcome(),
        Outcome::Failed
    );

    // Fail: all ports ("0") open to ::/0
    let mut fail_all = passing_inputs(now);
    fail_all.firewalls[0]
        .inbound_rules
        .push(FirewallInboundRule {
            protocol: "tcp".to_owned(),
            ports: "0".to_owned(),
            action: Some("allow".to_owned()),
            source_addresses: vec!["::/0".to_owned()],
        });
    let res_fail = eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &fail_all);
    assert_eq!(res_fail.outcome(), Outcome::Failed);
    assert_replayable(&res_fail);

    // InsufficientEvidence: missing firewall:read
    let mut missing = passing_inputs(now);
    missing.firewalls.clear();
    missing.firewalls_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &missing),
        "firewall:read",
    );
}

#[test]
fn rule_08_firewall_no_open_sensitive_ports() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(FIREWALL_NO_OPEN_SENSITIVE_PORTS, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: PostgreSQL port 5432 open via range 5400-5500 to 0.0.0.0/0
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.firewalls[0]
        .inbound_rules
        .push(FirewallInboundRule {
            protocol: "tcp".to_owned(),
            ports: "5400-5500".to_owned(),
            action: Some("allow".to_owned()),
            source_addresses: vec!["0.0.0.0/0".to_owned()],
        });
    let fail = eval(FIREWALL_NO_OPEN_SENSITIVE_PORTS, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: sensitivePorts unset
    let mut unset = passing_inputs(now);
    unset.parameters.sensitive_ports = None;
    assert_eq!(
        eval(FIREWALL_NO_OPEN_SENSITIVE_PORTS, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.firewalls.clear();
    missing.firewalls_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(FIREWALL_NO_OPEN_SENSITIVE_PORTS, &missing),
        "firewall:read",
    );
}

#[test]
fn rule_09_droplets_have_firewall() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DROPLETS_HAVE_FIREWALL, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: active public Droplet with no matching succeeded firewall
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.firewalls.clear();
    let fail = eval(DROPLETS_HAVE_FIREWALL, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing droplet:read
    let mut missing = passing_inputs(now);
    missing.droplets.clear();
    missing.droplets_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DROPLETS_HAVE_FIREWALL, &missing), "droplet:read");
}

#[test]
fn rule_10_vpc_custom_isolation() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(VPC_CUSTOM_ISOLATION, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: workload inside default VPC
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.vpcs[0].is_default = true;
    let fail = eval(VPC_CUSTOM_ISOLATION, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: no VPCs/workloads
    let mut empty = passing_inputs(now);
    empty.vpcs.clear();
    assert_eq!(
        eval(VPC_CUSTOM_ISOLATION, &empty).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing vpc:read
    let mut missing = passing_inputs(now);
    missing.vpcs.clear();
    missing.vpcs_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(VPC_CUSTOM_ISOLATION, &missing), "vpc:read");
}

#[test]
fn rule_11_lb_https_and_redirect() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(LB_HTTPS_AND_REDIRECT, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: HTTP listener without redirect_http_to_https
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.load_balancers[0].redirect_http_to_https = false;
    let fail = eval(LB_HTTPS_AND_REDIRECT, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing load_balancer:read
    let mut missing = passing_inputs(now);
    missing.load_balancers.clear();
    missing.load_balancers_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(LB_HTTPS_AND_REDIRECT, &missing), "load_balancer:read");
}

#[test]
fn rule_12_lb_strong_tls_cipher_policy() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(LB_STRONG_TLS_CIPHER_POLICY, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: DEFAULT cipher policy
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.load_balancers[0].tls_cipher_policy = Some("DEFAULT".to_owned());
    let fail = eval(LB_STRONG_TLS_CIPHER_POLICY, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: tls_cipher_policy absent
    let mut absent = passing_inputs(now);
    absent.load_balancers[0].tls_cipher_policy = None;
    assert_eq!(
        eval(LB_STRONG_TLS_CIPHER_POLICY, &absent).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.load_balancers.clear();
    missing.load_balancers_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(LB_STRONG_TLS_CIPHER_POLICY, &missing),
        "load_balancer:read",
    );
}

#[test]
fn rule_13_database_trusted_sources_restricted() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_TRUSTED_SOURCES_RESTRICTED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: empty Trusted Sources list
    let mut fail_empty = passing_inputs(now);
    fail_empty.databases[0].firewall_rules = Some(vec![]);
    assert_eq!(
        eval(DATABASE_TRUSTED_SOURCES_RESTRICTED, &fail_empty).outcome(),
        Outcome::Failed
    );

    // Fail: wildcard 0.0.0.0/0
    let mut fail_wild = passing_inputs(now);
    fail_wild.databases[0].firewall_rules = Some(vec![DatabaseFirewallRule {
        rule_type: "ip_addr".to_owned(),
        value: "0.0.0.0/0".to_owned(),
    }]);
    let fail = eval(DATABASE_TRUSTED_SOURCES_RESTRICTED, &fail_wild);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing database:read
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(DATABASE_TRUSTED_SOURCES_RESTRICTED, &missing),
        "database:read",
    );
}

#[test]
fn rule_14_database_tls_enforced() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_TLS_ENFORCED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: Valkey with valkey_ssl=false
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.databases[0].engine = "valkey".to_owned();
    fail_inputs.databases[0].valkey_ssl = Some(false);
    let fail = eval(DATABASE_TLS_ENFORCED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing database:read
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DATABASE_TLS_ENFORCED, &missing), "database:read");
}

#[test]
fn rule_15_database_supported_version() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: engine past EOL
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.databases[0].version_end_of_life = Some(now - Duration::days(1));
    let fail = eval(DATABASE_SUPPORTED_VERSION, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing database:read
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DATABASE_SUPPORTED_VERSION, &missing), "database:read");
}

#[test]
fn rule_16_database_backups_present() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: stale backup older than 48h
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.databases[0].backups = Some(vec![DatabaseBackup {
        created_at: now - Duration::hours(96),
        size_gigabytes: Some("10".to_owned()),
    }]);
    let fail = eval(DATABASE_BACKUPS_PRESENT, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: Kafka has no managed backup API
    let mut kafka = passing_inputs(now);
    kafka.databases[0].engine = "kafka".to_owned();
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &kafka).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: maxBackupAgeHours unset
    let mut unset = passing_inputs(now);
    unset.parameters.max_backup_age_hours = None;
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing database:read
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DATABASE_BACKUPS_PRESENT, &missing), "database:read");
}

#[test]
fn rule_17_database_high_availability_plan_gate() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_HIGH_AVAILABILITY, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: Advanced Edition production cluster without standby node
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.databases[0].engine = "advanced_pg".to_owned();
    fail_inputs.databases[0].num_nodes = 1;
    fail_inputs.databases[0].has_standby_connection = false;
    let fail = eval(DATABASE_HIGH_AVAILABILITY, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): Standard Edition PG cannot add standby nodes — NEVER Fail!
    let mut std_pg = passing_inputs(now);
    std_pg.databases[0].engine = "pg".to_owned();
    std_pg.databases[0].num_nodes = 1;
    std_pg.databases[0].has_standby_connection = false;
    let res = eval(DATABASE_HIGH_AVAILABILITY, &std_pg);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DATABASE_HIGH_AVAILABILITY, &missing), "database:read");
}

#[test]
fn rule_18_database_logsink_and_audit_logging() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: pgaudit disabled OR rsyslog TLS disabled
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.databases[0].pgaudit_enabled = Some(false);
    let fail = eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // Fail: zero Logsinks configured (Logsinks are free GA on all Managed Databases)
    let mut no_sink = passing_inputs(now);
    no_sink.databases[0].logsinks = Some(vec![]);
    let res = eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &no_sink);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        !res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // Fail: combined pgaudit=false + zero Logsinks still counts as failing_count == 1
    // and names both reasons in one observation without OutOfLicence.
    let mut combined = passing_inputs(now);
    combined.databases[0].logsinks = Some(vec![]);
    combined.databases[0].pgaudit_enabled = Some(false);
    let receipt = Receipt::new(combined.clone());
    let assessment = receipt
        .assessments
        .iter()
        .find(|a| a.rule_id == DATABASE_LOGSINK_AND_AUDIT_LOGGING.id)
        .expect("logsink assessment");
    assert_eq!(assessment.outcome, RuleOutcome::Failed);
    assert_eq!(assessment.failing_count, 1);
    assert!(
        !assessment
            .coverage_reasons
            .contains(&CoverageReason::OutOfLicence)
    );
    let combined_res = eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &combined);
    assert_eq!(combined_res.outcome(), Outcome::Failed);
    let logsink_obs: Vec<&Observation> = combined_res
        .observations()
        .iter()
        .filter(|o| o.key == "db-logsink-db-prod-1")
        .collect();
    assert_eq!(logsink_obs.len(), 1);
    assert!(logsink_obs[0].detail.contains("zero Logsinks configured"));
    assert!(logsink_obs[0].detail.contains("audit logging disabled"));
    assert_replayable(&combined_res);

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.databases.clear();
    missing.databases_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &missing),
        "database:read",
    );
}

#[test]
fn rule_19_doks_supported_version_and_auto_upgrade() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: auto_upgrade disabled
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.doks_clusters[0].auto_upgrade = false;
    let fail = eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing kubernetes:read
    let mut missing = passing_inputs(now);
    missing.doks_clusters.clear();
    missing.doks_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &missing),
        "kubernetes:read",
    );
}

#[test]
fn rule_20_doks_ha_and_surge_upgrade_plan_gate() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DOKS_HA_AND_SURGE_UPGRADE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: surge_upgrade ($0) disabled
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.doks_clusters[0].surge_upgrade = false;
    let fail = eval(DOKS_HA_AND_SURGE_UPGRADE, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): HA ($40/mo paid add-on) disabled — NEVER Fail!
    let mut no_ha = passing_inputs(now);
    no_ha.doks_clusters[0].ha = false;
    let res = eval(DOKS_HA_AND_SURGE_UPGRADE, &no_ha);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing kubernetes:read
    let mut missing = passing_inputs(now);
    missing.doks_clusters.clear();
    missing.doks_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(DOKS_HA_AND_SURGE_UPGRADE, &missing),
        "kubernetes:read",
    );
}

#[test]
fn rule_21_doks_network_isolation_and_cpf_plan_gate() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: active Control Plane Firewall allows 0.0.0.0/0
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.doks_clusters[0].control_plane_firewall = Some(DoksControlPlaneFirewall {
        enabled: true,
        allowed_addresses: vec!["0.0.0.0/0".to_owned()],
    });
    let fail = eval(
        DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL,
        &fail_inputs,
    );
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // Fail: Control Plane Firewall (free GA) absent or disabled
    for cpf in [
        None,
        Some(DoksControlPlaneFirewall {
            enabled: false,
            allowed_addresses: vec![],
        }),
    ] {
        let mut no_cpf = passing_inputs(now);
        no_cpf.doks_clusters[0].control_plane_firewall = cpf;
        let res = eval(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL, &no_cpf);
        assert_eq!(res.outcome(), Outcome::Failed);
        assert!(
            !res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
        assert_replayable(&res);
    }

    // InsufficientEvidence (OutOfLicence): isolated workers (paid NAT Gateway) false — NEVER Fail!
    let mut no_iso = passing_inputs(now);
    no_iso.doks_clusters[0].isolated_workers = false;
    let res_iso = eval(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL, &no_iso);
    assert_eq!(res_iso.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res_iso
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // InsufficientEvidence: missing kubernetes:read / vpc:read
    let mut missing = passing_inputs(now);
    missing.doks_clusters.clear();
    missing.doks_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL, &missing),
        "vpc:read",
    );
}

#[test]
fn rule_22_doks_sso_enforced() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(eval(DOKS_SSO_ENFORCED, &inputs).outcome(), Outcome::Passed);

    // Fail: SSO enabled but required=false
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.doks_clusters[0].sso = Some(DoksSso {
        enabled: true,
        required: false,
        issuer_url: "https://idp.northwind.example".to_owned(),
        client_id: "doks-client".to_owned(),
    });
    let fail = eval(DOKS_SSO_ENFORCED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // Fail: DOKS OIDC SSO (free GA) absent or disabled
    for sso in [
        None,
        Some(DoksSso {
            enabled: false,
            required: false,
            issuer_url: String::new(),
            client_id: String::new(),
        }),
    ] {
        let mut disabled = passing_inputs(now);
        disabled.doks_clusters[0].sso = sso;
        let res = eval(DOKS_SSO_ENFORCED, &disabled);
        assert_eq!(res.outcome(), Outcome::Failed);
        assert!(
            !res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
        assert_replayable(&res);
    }

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.doks_clusters.clear();
    missing.doks_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DOKS_SSO_ENFORCED, &missing), "kubernetes:read");
}

#[test]
fn rule_23_certificates_valid_and_not_expiring() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: certificate expiring within minCertificateValidityDays
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.certificates[0].not_after = Some(now + Duration::days(3));
    let fail = eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing parameter
    let mut unset = passing_inputs(now);
    unset.parameters.min_certificate_validity_days = None;
    assert_eq!(
        eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing certificate:read
    let mut missing = passing_inputs(now);
    missing.certificates.clear();
    missing.certificates_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &missing),
        "certificate:read",
    );
}

#[test]
fn rule_24_cdn_custom_domain_tls() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(CDN_CUSTOM_DOMAIN_TLS, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: custom domain without certificate_id
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.cdn_endpoints[0].certificate_id = None;
    let fail = eval(CDN_CUSTOM_DOMAIN_TLS, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing cdn:read
    let mut missing = passing_inputs(now);
    missing.cdn_endpoints.clear();
    missing.cdn_endpoints_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(CDN_CUSTOM_DOMAIN_TLS, &missing), "cdn:read");
}

#[test]
fn rule_25_app_platform_tls_and_threat_control() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(APP_PLATFORM_TLS_AND_THREAT_CONTROL, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: TLS version below 1.2
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.apps[0].domains[0].minimum_tls_version = Some("1.0".to_owned());
    let fail = eval(APP_PLATFORM_TLS_AND_THREAT_CONTROL, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing app:read
    let mut missing = passing_inputs(now);
    missing.apps.clear();
    missing.apps_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(APP_PLATFORM_TLS_AND_THREAT_CONTROL, &missing),
        "app:read",
    );
}

#[test]
fn rule_26_droplet_backups_enabled() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(DROPLET_BACKUPS_ENABLED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: backup disabled on stateful Droplet
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.droplet_backup_policies[0].backup_enabled = false;
    let fail = eval(DROPLET_BACKUPS_ENABLED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // Ephemeral k8s-worker Droplet without backups still passes
    let mut worker_inputs = passing_inputs(now);
    worker_inputs.droplets.push(Droplet {
        id: 202,
        name: "k8s-node-1".to_owned(),
        status: "active".to_owned(),
        region: "nyc3".to_owned(),
        created_at: Some(now - Duration::days(30)),
        tags: vec![DOKS_WORKER_TAG.to_owned()],
        features: vec![],
        has_public_ipv4: true,
        has_public_ipv6: false,
        latest_backup_at: None,
    });
    assert_eq!(
        eval(DROPLET_BACKUPS_ENABLED, &worker_inputs).outcome(),
        Outcome::Passed
    );

    // InsufficientEvidence: missing scope
    let mut missing = passing_inputs(now);
    missing.droplets.clear();
    missing.droplets_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(DROPLET_BACKUPS_ENABLED, &missing), "droplet:read");
}

#[test]
fn rule_27_volume_snapshots_recent() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(VOLUME_SNAPSHOTS_RECENT, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: snapshot older than 7 days
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.volume_snapshots[0].created_at = now - Duration::days(30);
    let fail = eval(VOLUME_SNAPSHOTS_RECENT, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: missing block_storage:read
    let mut missing = passing_inputs(now);
    missing.volumes.clear();
    missing.volumes_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(VOLUME_SNAPSHOTS_RECENT, &missing),
        "block_storage:read",
    );
}

#[test]
fn rule_28_monitoring_alert_policies_active() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(MONITORING_ALERT_POLICIES_ACTIVE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: all alert policies disabled
    let mut fail_inputs = passing_inputs(now);
    for p in &mut fail_inputs.monitoring_alerts {
        p.enabled = false;
    }
    fail_inputs.insights_alert_rules.clear();
    let fail = eval(MONITORING_ALERT_POLICIES_ACTIVE, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // Optional insights:read 403 does NOT prevent pass when classic monitoring alerts cover all
    let mut classic_only = passing_inputs(now);
    classic_only.insights_alert_rules.clear();
    classic_only.insights_alert_rules_error = Some(SourceError::PermissionDenied);
    assert_eq!(
        eval(MONITORING_ALERT_POLICIES_ACTIVE, &classic_only).outcome(),
        Outcome::Passed
    );

    // InsufficientEvidence: missing monitoring:read
    let mut missing = passing_inputs(now);
    missing.monitoring_alerts.clear();
    missing.monitoring_alerts_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(MONITORING_ALERT_POLICIES_ACTIVE, &missing),
        "monitoring:read",
    );
}

#[test]
fn rule_29_app_platform_secrets_encrypted() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: sensitive key stored as GENERAL plaintext
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.apps[0].env_vars.push(AppEnvVarMeta {
        component_name: "api".to_owned(),
        key: "STRIPE_API_KEY".to_owned(),
        scope: "RUN_TIME".to_owned(),
        env_type: "GENERAL".to_owned(),
    });
    let fail = eval(APP_PLATFORM_SECRETS_ENCRYPTED, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: secretKeyPatterns unset
    let mut unset = passing_inputs(now);
    unset.parameters.secret_key_patterns = None;
    assert_eq!(
        eval(APP_PLATFORM_SECRETS_ENCRYPTED, &unset).outcome(),
        Outcome::InsufficientEvidence
    );

    // InsufficientEvidence: missing app:read
    let mut missing = passing_inputs(now);
    missing.apps.clear();
    missing.apps_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(APP_PLATFORM_SECRETS_ENCRYPTED, &missing), "app:read");
}

#[test]
fn rule_30_secrets_manager_rotation_hygiene() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(SECRETS_MANAGER_ROTATION_HYGIENE, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: active secret updated_at older than 90 days
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.secrets_metadata[0].updated_at = Some(now - Duration::days(150));
    let fail = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): Secrets Manager unused (0 secrets) — NEVER Fail!
    let mut unused = passing_inputs(now);
    unused.secrets_metadata.clear();
    let res = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &unused);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing security:read (NEVER names secret:read!)
    let mut missing = passing_inputs(now);
    missing.secrets_metadata.clear();
    missing.secrets_error = Some(SourceError::PermissionDenied);
    let miss_res = eval(SECRETS_MANAGER_ROTATION_HYGIENE, &missing);
    assert_missing_scope_names(&miss_res, "security:read");
    for obs in miss_res.observations() {
        assert!(!obs.detail.contains("secret:read"));
    }
}

#[test]
fn rule_31_cspm_recent_scan_completed_and_basic_plan_gate() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(CSPM_RECENT_SCAN_COMPLETED, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: CSPM_NOT_ENABLED (Free plan is $0 across all regions)
    let mut disabled = passing_inputs(now);
    disabled.cspm_latest_scan = Some(CspmScan {
        id: String::new(),
        status: "CSPM_NOT_ENABLED".to_owned(),
        created_at: None,
    });
    let fail = eval(CSPM_RECENT_SCAN_COMPLETED, &disabled);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence (OutOfLicence): requireBasicWorkloadCoverage=true without Basic plan — NEVER Fail!
    let mut free_only = passing_inputs(now);
    free_only.parameters.require_basic_workload_coverage = Some(true);
    free_only.cspm_settings = Some(CspmSettings {
        has_basic_tier_coverage: false,
        basic_covered_workloads: 0,
        basic_covered_tags: 0,
        suppressions_count: 0,
    });
    let res = eval(CSPM_RECENT_SCAN_COMPLETED, &free_only);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

    // InsufficientEvidence: missing security:read
    let mut missing = passing_inputs(now);
    missing.cspm_latest_scan = None;
    missing.cspm_scan_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(&eval(CSPM_RECENT_SCAN_COMPLETED, &missing), "security:read");
}

#[test]
fn rule_32_cspm_no_critical_high_findings() {
    let now = Utc::now();
    let inputs = passing_inputs(now);
    assert_eq!(
        eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &inputs).outcome(),
        Outcome::Passed
    );

    // Fail: unsuppressed CRITICAL finding
    let mut fail_inputs = passing_inputs(now);
    fail_inputs.cspm_critical_high_findings = vec![CspmFinding {
        uuid: "find-1".to_owned(),
        rule_uuid: "rule-mfa-1".to_owned(),
        name: "User account without MFA".to_owned(),
        severity: "CRITICAL".to_owned(),
        affected_resources_count: 1,
        found_at: Some(now - Duration::days(1)),
        suppressed: false,
        affected_resource_urns: vec!["do:team:team-northwind-1".to_owned()],
    }];
    let fail = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &fail_inputs);
    assert_eq!(fail.outcome(), Outcome::Failed);
    assert_replayable(&fail);

    // InsufficientEvidence: CSPM not enabled / stale scan — NEVER Fail on this rule!
    let mut stale = passing_inputs(now);
    stale.cspm_latest_scan = Some(CspmScan {
        id: "scan-old".to_owned(),
        status: "COMPLETED".to_owned(),
        created_at: Some(now - Duration::days(30)),
    });
    let res = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &stale);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_replayable(&res);

    // Free plan (no Basic workloads) with zero findings still passes and records accurate Free Standard scope (F-87)
    let mut free_tier = passing_inputs(now);
    free_tier.cspm_settings = Some(CspmSettings {
        has_basic_tier_coverage: false,
        basic_covered_workloads: 0,
        basic_covered_tags: 0,
        suppressions_count: 0,
    });
    let free_res = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &free_tier);
    assert_eq!(free_res.outcome(), Outcome::Passed);
    let tier_obs = free_res
        .observations()
        .iter()
        .find(|o| o.key == "cspm-tier-scope")
        .expect("cspm-tier-scope observation");
    assert!(!tier_obs.detail.contains("Spaces public-write"));
    assert!(tier_obs.detail.contains("domains"));

    // InsufficientEvidence: missing security:read
    let mut missing = passing_inputs(now);
    missing.cspm_latest_scan = None;
    missing.cspm_scan_error = Some(SourceError::PermissionDenied);
    assert_missing_scope_names(
        &eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &missing),
        "security:read",
    );
}

// ============================================================================
// 3. HTTP client: end-to-end collection, multi-page pagination, SSRF, 429,
//    error classification, and secret redaction
// ============================================================================

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn end_to_end_collect_redacts_all_secrets_and_never_calls_secret_value_endpoint() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).expect("parse PAT");

    // Capture tracing logs while verifying & collecting
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Verify Debug/Display redaction on token, seal, and config
    let secret = EncryptionSecret::from_bytes(&[42; 32]);
    let seal = TokenSeal::new(&secret);
    let (_pat_dir, pat_path) = token_file();
    let cfg = Config::fixture("northwind", fake.origin.clone(), pat_path);
    tracing::info!(?token, %token, ?seal, ?cfg, "testing redaction");
    assert_eq!(format!("{token:?}"), "AccessToken(..)");
    assert_eq!(format!("{token}"), "AccessToken(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
    assert!(!format!("{cfg:?}").contains(TOKEN));

    // Seal & open round-trip + AAD binding check
    let sealed = seal.seal("northwind", "team-northwind-1", &token).unwrap();
    assert_eq!(
        seal.open("northwind", "team-northwind-1", &sealed),
        Some(token.clone())
    );
    assert!(seal.open("other-ws", "team-northwind-1", &sealed).is_none());
    assert!(seal.open("northwind", "other-team", &sealed).is_none());

    let started = Utc::now();
    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    let finished = Utc::now().max(inputs.observed_at);

    // Confirm GET /v2/security/secrets/{secret} and unused DOKS /upgrades were NEVER requested
    assert_eq!(fake.hits("/v2/security/secrets/stripe-api-key"), 0);
    assert_eq!(fake.hits("/v2/kubernetes/clusters/doks-prod-1/upgrades"), 0);
    assert_eq!(fake.hits("/v2/security/secrets?per_page=200&page=1"), 1);
    assert_eq!(inputs.secrets_metadata[0].version, "3");
    assert_eq!(inputs.vpcs[0].members[0].tags, vec!["prod".to_owned()]);

    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.replay(), receipt);
    let results = evaluate_all("northwind", &inputs, started, finished);
    assert_eq!(results.len(), 32);
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "end-to-end rule {} failed: {}",
            result.collection().rule.id,
            result.description()
        );
        assert_replayable(result);
    }

    // Secret redaction check across serialized receipt, observations, and tracing logs
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    let results_json = serde_json::to_string(&results).unwrap();
    let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
    for secret_needle in [
        TOKEN,
        CANARY_APP_ENV_VALUE,
        CANARY_DB_PASSWORD,
        CANARY_MONITORING_PASSWORD,
        "must-never-be-stored",
        "secret-pass",
    ] {
        assert!(
            !receipt_json.contains(secret_needle),
            "secret leaked into receipt JSON: {secret_needle}"
        );
        assert!(
            !results_json.contains(secret_needle),
            "secret leaked into check results JSON: {secret_needle}"
        );
        assert!(
            !logs.contains(secret_needle),
            "secret leaked into tracing logs: {secret_needle}"
        );
    }
}

#[tokio::test]
async fn multi_page_pagination_ssrf_guard_and_rate_limit_retry() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    let token = AccessToken::parse(TOKEN).unwrap();

    // Multi-page firewalls across 2 pages, with first request returning 429 + Retry-After: 0
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "id": "too_many_requests", "message": "API Rate limit exceeded." }),
            )
            .header("Retry-After", "0"),
            Page::ok(json!({
                "firewalls": [{
                    "id": "fw-p1",
                    "name": "fw-page-1",
                    "status": "succeeded",
                    "droplet_ids": [201],
                    "tags": ["prod"],
                    "inbound_rules": []
                }],
                "links": { "pages": { "next": fake.link("/v2/firewalls?per_page=200&page=2") } },
                "meta": { "total": 2 }
            })),
        ],
    );
    fake.set(
        "/v2/firewalls?per_page=200&page=2",
        vec![Page::ok(json!({
            "firewalls": [{
                "id": "fw-p2",
                "name": "fw-page-2",
                "status": "succeeded",
                "droplet_ids": [],
                "tags": [],
                "inbound_rules": [{
                    "protocol": "tcp",
                    "ports": "22",
                    "action": "allow",
                    "sources": { "addresses": ["0.0.0.0/0"] }
                }]
            }],
            "meta": { "total": 2 }
        }))],
    );

    // Token-based multi-page Insights destinations (exercises clearing page_token and advancing
    // page_num from pagination.page rather than re-fetching page 2)
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=1",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-1",
                "name": "Dest 1",
                "endpoint": "https://logs1.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "next_page_token": "tok-page-2" }
        }))],
    );
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&page_token=tok-page-2",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-siem-1",
                "name": "Dest 2",
                "endpoint": "https://logs2.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "page": 2, "pages": 3 }
        }))],
    );
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=3",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-siem-2",
                "name": "Dest 3",
                "endpoint": "https://logs3.northwind.example/otlp",
                "enabled": true,
                "status": { "delivery_status": "DELIVERY_STATUS_ACTIVE" }
            }],
            "pagination": { "page": 3, "pages": 3 }
        }))],
    );

    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs.firewalls.len(), 2);
    assert_eq!(inputs.firewalls_error, None);
    assert_eq!(fake.hits("/v2/firewalls?per_page=200&page=1"), 2);
    assert_eq!(fake.hits("/v2/firewalls?per_page=200&page=2"), 1);
    assert_eq!(inputs.insights_log_export_error, None);
    let dest_uuids: Vec<&str> = inputs
        .insights_log_destinations
        .iter()
        .map(|d| d.uuid.as_str())
        .collect();
    assert_eq!(dest_uuids, vec!["dest-1", "dest-siem-1", "dest-siem-2"]);
    assert_eq!(
        fake.hits("/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=2"),
        0
    );
    assert_eq!(
        fake.hits("/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=3"),
        1
    );
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs).outcome(),
        Outcome::Failed
    );

    // SSRF guard: off-origin next link MUST abort with PaginationGap
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::ok(json!({
            "firewalls": [{
                "id": "fw-p1",
                "name": "fw-page-1",
                "status": "succeeded",
                "droplet_ids": [],
                "tags": [],
                "inbound_rules": []
            }],
            "links": { "pages": { "next": "https://evil.example/v2/firewalls?page=2" } },
            "meta": { "total": 2 }
        }))],
    );
    let ssrf_inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(
        ssrf_inputs.firewalls_error,
        Some(SourceError::PaginationGap)
    );
    let fw_res = eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &ssrf_inputs);
    assert_eq!(fw_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        fw_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );
}

#[tokio::test]
async fn error_classification_distinguishes_401_403_402_and_revoked_token() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();

    // 401 on revoked token -> Authentication (never MissingScope/PermissionDenied) and Revoked with reason: None
    fake.revoke();
    assert_eq!(
        client.verify_account(&token, request_deadline()).await,
        Err(SourceError::Authentication)
    );
    let revoked_inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(10),
        )
        .await;
    assert_eq!(
        revoked_inputs.firewalls_error,
        Some(SourceError::Authentication)
    );
    assert!(!revoked_inputs.observed_any());
    let revoked_health = revoked_inputs.health();
    assert_eq!(revoked_health.state, HealthState::Revoked);
    assert_eq!(revoked_health.reason, None);

    // Fresh server with 402 plan gate on MicroVMs and 403 permission denied on certificates
    let fake2 = FakeDigitalocean::start().await;
    let client2 = DigitaloceanClient::new(fake2.origin.clone()).unwrap();
    fake2.set(
        "/v2/microvms?per_page=200&page=1",
        vec![Page::status(
            StatusCode::PAYMENT_REQUIRED,
            json!({ "id": "payment_required", "message": "MicroVMs unavailable on free trial." }),
        )],
    );
    fake2.set(
        "/v2/certificates?per_page=200&page=1",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            json!({ "id": "forbidden", "message": "Token lacks certificate:read" }),
        )],
    );
    let inputs2 = client2
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs2.microvms_error, Some(SourceError::PlanNotIncluded));
    assert_eq!(
        inputs2.certificates_error,
        Some(SourceError::PermissionDenied)
    );
    assert!(!inputs2.is_minimal_starting_scope());
    assert_eq!(inputs2.health().state, HealthState::Degraded);
}

#[test]
fn token_parser_and_config_loader_enforce_security_boundaries() {
    assert!(AccessToken::parse(TOKEN).is_some());
    assert!(AccessToken::parse("  dop_v1_valid_token  ").is_some());
    assert!(AccessToken::parse("dop_v1_").is_none());
    assert!(AccessToken::parse("doo_v1_oauth_not_pat").is_none());
    assert!(AccessToken::parse("plain-password").is_none());
    assert!(AccessToken::parse("dop_v1_has space").is_none());

    let private_policy = AccessPolicy::new("https://compliance.northwind.example/", false, false)
        .expect("valid private policy");
    let demo_policy =
        AccessPolicy::new("http://127.0.0.1:3000/", true, true).expect("valid demo policy");
    let make_secret = || Ok(Some(EncryptionSecret::from_bytes(&[9; 32])));

    // Unset -> None
    assert!(
        Config::load_with(&private_policy, true, &|_| None, make_secret)
            .unwrap()
            .is_none()
    );

    // Public demo refused
    let ws_only = |key: &str| (key == WORKSPACE_SETTING).then(|| "northwind".to_owned());
    assert!(Config::load_with(&demo_policy, true, &ws_only, make_secret).is_err());

    // Missing shared OIDC refused
    assert!(Config::load_with(&private_policy, false, &ws_only, make_secret).is_err());

    // Missing OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE refused (319-1)
    let missing_file_err = Config::load_with(&private_policy, true, &ws_only, make_secret)
        .unwrap_err()
        .to_string();
    assert!(missing_file_err.contains("OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE"));

    // Missing file path on disk refused
    let missing_disk = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some("/nonexistent/digitalocean-pat-file".to_owned()),
        _ => None,
    };
    let unreadable_err = Config::load_with(&private_policy, true, &missing_disk, make_secret)
        .unwrap_err()
        .to_string();
    assert!(unreadable_err.contains("could not be read"));

    // Non-regular file (directory) refused
    let dir = tempfile::tempdir().expect("temp dir");
    let dir_str = dir.path().to_str().unwrap().to_owned();
    let dir_lookup = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some(dir_str.clone()),
        _ => None,
    };
    let non_reg_err = Config::load_with(&private_policy, true, &dir_lookup, make_secret)
        .unwrap_err()
        .to_string();
    assert!(non_reg_err.contains("regular file"));

    // Symlink refused
    #[cfg(unix)]
    {
        let (_tdir, target) = token_file();
        let link = dir.path().join("pat-link");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let link_str = link.to_str().unwrap().to_owned();
        let link_lookup = |key: &str| match key {
            WORKSPACE_SETTING => Some("northwind".to_owned()),
            TOKEN_FILE_SETTING => Some(link_str.clone()),
            _ => None,
        };
        let sym_err = Config::load_with(&private_policy, true, &link_lookup, make_secret)
            .unwrap_err()
            .to_string();
        assert!(sym_err.contains("regular file"));
    }

    // Invalid credential content refused
    let bad_pat = dir.path().join("bad-pat");
    std::fs::write(&bad_pat, "not-a-valid-do-pat\n").expect("write bad pat");
    let bad_str = bad_pat.to_str().unwrap().to_owned();
    let bad_lookup = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some(bad_str.clone()),
        _ => None,
    };
    let bad_err = Config::load_with(&private_policy, true, &bad_lookup, make_secret)
        .unwrap_err()
        .to_string();
    assert!(bad_err.contains("valid credential"));

    // Valid token file + missing encryption secret refused
    let (_dir, path) = token_file();
    let path_str = path.to_str().unwrap().to_owned();
    let with_file = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some(path_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &with_file, || Ok(None)).is_err());

    // Demo workspace name refused
    let demo_ws = |key: &str| match key {
        WORKSPACE_SETTING => Some("demo".to_owned()),
        TOKEN_FILE_SETTING => Some(path_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &demo_ws, make_secret).is_err());

    // Valid configuration with regular readable token file
    let cfg_file = Config::load_with(&private_policy, true, &with_file, make_secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg_file.workspace(), "northwind");
    assert_eq!(cfg_file.secret_reference().reference(), path_str);
}

// ============================================================================
// 4. Regression tests for PR #319 review findings
// ============================================================================

#[tokio::test]
async fn rate_limit_retry_after_u64_max_and_zero_storm_do_not_panic_or_spin() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    let token = AccessToken::parse(TOKEN).unwrap();

    // Retry-After: u64::MAX must never panic on Instant arithmetic and must immediately return RateLimited
    fake.set(
        "/v2/account",
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "id": "too_many_requests", "message": "Rate limit exceeded." }),
            )
            .header("Retry-After", &u64::MAX.to_string()),
        ],
    );
    let err = client
        .verify_account(&token, Instant::now() + std::time::Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(err, SourceError::RateLimited);
    assert_eq!(fake.hits("/v2/account"), 1);

    // Retry-After: 0 storm must stop at existing retry bound (1 initial + 3 retries = 4 hits)
    let fake2 = FakeDigitalocean::start().await;
    let client2 = DigitaloceanClient::new(fake2.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    fake2.set(
        "/v2/account",
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "id": "too_many_requests", "message": "Rate limit exceeded." }),
            )
            .header("Retry-After", "0"),
        ],
    );
    let err2 = client2
        .verify_account(&token, Instant::now() + std::time::Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(err2, SourceError::RateLimited);
    assert_eq!(fake2.hits("/v2/account"), 4);
}

#[test]
fn numeric_parameter_bounds_reject_u32_max_and_replay_never_panics() {
    type ParamCase = (&'static str, fn(&mut Parameters));

    let now = Utc::now();
    assert!(full_parameters().validate(now).is_ok());

    let cases: &[ParamCase] = &[
        ("invalid_max_spaces_key_age_days", |p| {
            p.max_spaces_key_age_days = Some(u32::MAX);
        }),
        ("invalid_min_rsa_key_bits", |p| {
            p.min_rsa_key_bits = Some(u32::MAX);
        }),
        ("invalid_min_rsa_key_bits", |p| {
            p.min_rsa_key_bits = Some(0);
        }),
        ("invalid_min_log_retention_days", |p| {
            p.min_log_retention_days = Some(u32::MAX);
        }),
        ("invalid_max_microvm_token_lifetime_days", |p| {
            p.max_microvm_token_lifetime_days = Some(u32::MAX);
        }),
        ("invalid_eol_warning_days", |p| {
            p.eol_warning_days = Some(u32::MAX);
        }),
        ("invalid_max_backup_age_hours", |p| {
            p.max_backup_age_hours = Some(u32::MAX);
        }),
        ("invalid_min_certificate_validity_days", |p| {
            p.min_certificate_validity_days = Some(u32::MAX);
        }),
        ("invalid_max_droplet_backup_age_days", |p| {
            p.max_droplet_backup_age_days = Some(u32::MAX);
        }),
        ("invalid_max_volume_snapshot_age_days", |p| {
            p.max_volume_snapshot_age_days = Some(u32::MAX);
        }),
        ("invalid_max_secret_age_days", |p| {
            p.max_secret_age_days = Some(u32::MAX);
        }),
        ("invalid_max_scan_age_days", |p| {
            p.max_scan_age_days = Some(u32::MAX);
        }),
        ("invalid_max_finding_age_days", |p| {
            p.max_finding_age_days = Some(u32::MAX);
        }),
    ];

    for &(expected_err, mutate) in cases {
        let mut params = full_parameters();
        mutate(&mut params);
        assert_eq!(
            params.validate(now).map_err(|code| code.as_str()),
            Err(expected_err)
        );
    }

    // Stored/replayed receipt with u32::MAX in EVERY numeric parameter must never panic
    let mut extreme = passing_inputs(now);
    extreme.parameters.max_spaces_key_age_days = Some(u32::MAX);
    extreme.parameters.min_rsa_key_bits = Some(u32::MAX);
    extreme.parameters.min_log_retention_days = Some(u32::MAX);
    extreme.parameters.max_microvm_token_lifetime_days = Some(u32::MAX);
    extreme.parameters.eol_warning_days = Some(u32::MAX);
    extreme.parameters.max_backup_age_hours = Some(u32::MAX);
    extreme.parameters.min_certificate_validity_days = Some(u32::MAX);
    extreme.parameters.max_droplet_backup_age_days = Some(u32::MAX);
    extreme.parameters.max_volume_snapshot_age_days = Some(u32::MAX);
    extreme.parameters.max_secret_age_days = Some(u32::MAX);
    extreme.parameters.max_scan_age_days = Some(u32::MAX);
    extreme.parameters.max_finding_age_days = Some(u32::MAX);

    let receipt = Receipt::new(extreme.clone());
    assert_eq!(receipt.replay(), receipt);
    let results = evaluate_all("northwind", &extreme, now - Duration::seconds(2), now);
    assert_eq!(results.len(), 32);
    for r in &results {
        assert_replayable(r);
    }
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        eval(CERTIFICATES_VALID_AND_NOT_EXPIRING, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &extreme).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn collect_refuses_target_mismatch_without_calling_other_endpoints() {
    let fake = FakeDigitalocean::start().await;
    fake.set_target("team-foreign-99", "Foreign Team");
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();

    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(10),
        )
        .await;
    assert_eq!(inputs.target_id, "team-northwind-1");
    assert_eq!(
        inputs.target_mismatch,
        Some(TargetMismatch {
            stored_target_id: "team-northwind-1".to_owned(),
            observed_target_id: "team-foreign-99".to_owned(),
        })
    );
    assert!(!inputs.observed_any());
    assert_eq!(inputs.health().state, HealthState::Revoked);
    assert_eq!(inputs.health().reason, None);
    assert_eq!(fake.hits("/v2/firewalls?per_page=200&page=1"), 0);
    assert_eq!(fake.hits("/v2/droplets?per_page=200&page=1"), 0);
}

#[tokio::test]
async fn nullable_json_arrays_deserialize_and_missing_required_wrappers_fail_closed() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();

    // Nullable arrays on firewalls, databases, volumes, droplets must deserialize as empty Vec
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::ok(json!({
            "firewalls": [{
                "id": "fw-nulls",
                "name": "null-arrays-fw",
                "status": "succeeded",
                "droplet_ids": null,
                "tags": null,
                "inbound_rules": null
            }],
            "meta": { "total": 1 }
        }))],
    );
    fake.set(
        "/v2/databases",
        vec![Page::ok(json!({
            "databases": [{
                "id": "db-nulls",
                "name": "db-null-tags",
                "engine": "pg",
                "version": "16",
                "tags": null
            }]
        }))],
    );
    fake.set(
        "/v2/databases/db-nulls/firewall",
        vec![Page::ok(json!({ "rules": null }))],
    );
    fake.set(
        "/v2/databases/db-nulls/config",
        vec![Page::ok(json!({ "config": {} }))],
    );
    fake.set(
        "/v2/databases/db-nulls/backups",
        vec![Page::ok(json!({ "backups": null }))],
    );
    fake.set(
        "/v2/databases/db-nulls/logsink",
        vec![Page::ok(json!({ "sinks": null }))],
    );
    fake.set(
        "/v2/volumes?per_page=200&page=1",
        vec![Page::ok(json!({
            "volumes": [{
                "id": "vol-nulls",
                "name": "vol-null",
                "size_gigabytes": 50,
                "droplet_ids": null,
                "tags": null
            }],
            "meta": { "total": 1 }
        }))],
    );

    // Missing required wrappers must fail closed with InvalidResponse
    fake.set(
        "/v2/monitoring/alerts?per_page=200&page=1",
        vec![Page::ok(json!({ "meta": { "total": 0 } }))],
    );
    fake.set(
        "/v2/insights/alert-rules?per_page=200&page=1",
        vec![Page::ok(json!({}))],
    );

    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs.firewalls_error, None);
    assert_eq!(inputs.firewalls.len(), 1);
    assert!(inputs.firewalls[0].droplet_ids.is_empty());
    assert!(inputs.firewalls[0].tags.is_empty());
    assert!(inputs.firewalls[0].inbound_rules.is_empty());
    assert_eq!(inputs.databases_error, None);
    assert!(inputs.databases[0].tags.is_empty());
    assert_eq!(inputs.volumes_error, None);
    assert!(inputs.volumes[0].droplet_ids.is_empty());
    assert!(inputs.volumes[0].tags.is_empty());
    assert_eq!(
        inputs.monitoring_alerts_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        inputs.insights_alert_rules_error,
        Some(SourceError::InvalidResponse)
    );
}

#[test]
fn large_population_and_cspm_urns_trim_to_portable_fits_with_failing_rows_first() {
    let now = Utc::now();

    // 1. Large Droplet population (5,000 droplets: 5 failing + 4,995 passing)
    let mut inputs = passing_inputs(now);
    inputs.droplets.clear();
    inputs.firewalls[0].droplet_ids.clear();
    for i in 1..=5_000_u64 {
        let protected = i > 5;
        if protected {
            inputs.firewalls[0].droplet_ids.push(i);
        }
        inputs.droplets.push(Droplet {
            id: i,
            name: format!("prod-web-node-with-long-descriptive-hostname-{i:05}"),
            status: "active".to_owned(),
            region: "nyc3".to_owned(),
            created_at: Some(now - Duration::days(10)),
            tags: vec![],
            features: vec!["monitoring".to_owned()],
            has_public_ipv4: true,
            has_public_ipv6: false,
            latest_backup_at: None,
        });
    }
    let result = eval(DROPLETS_HAVE_FIREWALL, &inputs);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(
        portable::fits("northwind", &result),
        "trimmed droplet result must fit within portable::MAX_BYTES"
    );
    assert_replayable(&result);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key == "items-not-listed"),
        "expected omitted-count observation"
    );
    // All 5 failing droplets must be retained ahead of passing droplets
    for failing_id in 1..=5 {
        assert!(
            result
                .observations()
                .iter()
                .any(|o| o.key == format!("droplet-{failing_id}")),
            "failing droplet-{failing_id} must be prioritized first"
        );
    }

    // 2. Single CSPM finding with 25,000 affected_resource_urns (exceeds MAX_BYTES)
    let mut cspm = passing_inputs(now);
    let urns: Vec<String> = (0..25_000)
        .map(|i| format!("do:droplet:resource-identifier-{i:08}-northwind-production"))
        .collect();
    cspm.cspm_critical_high_findings = vec![CspmFinding {
        uuid: "find-huge".to_owned(),
        rule_uuid: "rule-huge".to_owned(),
        name: "Massive finding".to_owned(),
        severity: "CRITICAL".to_owned(),
        affected_resources_count: 25_000,
        found_at: Some(now - Duration::days(1)),
        suppressed: false,
        affected_resource_urns: urns,
    }];
    let cspm_res = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &cspm);
    assert_eq!(cspm_res.outcome(), Outcome::Failed);
    assert!(
        portable::fits("northwind", &cspm_res),
        "trimmed CSPM finding must fit within portable::MAX_BYTES"
    );
    assert_replayable(&cspm_res);
    let finding_obs = cspm_res
        .observations()
        .iter()
        .find(|o| o.key == "cspm-finding-find-huge")
        .expect("finding observation must be retained with truncated URN list");
    assert!(finding_obs.detail.contains("omitted)"));
}

#[tokio::test]
async fn minimal_starting_scope_with_zero_firewalls_observes_any_and_stays_verified() {
    let fake = FakeDigitalocean::start().await;
    fake.set_minimal_starting_scope(json!([]));
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();

    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert!(inputs.firewalls.is_empty());
    assert_eq!(inputs.firewalls_error, None);
    assert!(inputs.observed_any());
    assert!(inputs.is_minimal_starting_scope());
    assert_eq!(inputs.health().state, HealthState::Verified);
    assert_eq!(inputs.health().reason, None);
    assert_eq!(
        eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs).outcome(),
        Outcome::Passed
    );
    assert_missing_scope_names(
        &eval(SPACES_KEYS_LEAST_PRIVILEGE, &inputs),
        "spaces_key:read",
    );
}

#[tokio::test]
async fn rule_edge_cases_319_8_9_32_33_34_behave_per_do_openapi() {
    let now = Utc::now();

    // 319-8 + 319-33: Insights delivery_status error/pending, unknown retention_days, surface errors
    let mut log_err = passing_inputs(now);
    log_err.insights_log_destinations[0].status = "DELIVERY_STATUS_ERROR".to_owned();
    assert_eq!(
        eval(LOG_EXPORT_CONFIGURED, &log_err).outcome(),
        Outcome::Failed
    );

    let mut log_pending = passing_inputs(now);
    log_pending.monitoring_sinks.clear();
    log_pending.apps[0].log_destinations.clear();
    log_pending.insights_log_destinations[0].status = "DELIVERY_STATUS_PENDING".to_owned();
    assert_eq!(
        eval(LOG_EXPORT_CONFIGURED, &log_pending).outcome(),
        Outcome::InsufficientEvidence
    );

    let mut log_unknown_ret = passing_inputs(now);
    log_unknown_ret.monitoring_sinks.push(MonitoringSink {
        id: "sink-unknown".to_owned(),
        name: "unknown-ret".to_owned(),
        destination_type: "opensearch_ext".to_owned(),
        retention_days: None,
        resource_urns: vec![],
    });
    assert_eq!(
        eval(LOG_EXPORT_CONFIGURED, &log_unknown_ret).outcome(),
        Outcome::InsufficientEvidence
    );

    let mut log_surface_err = passing_inputs(now);
    log_surface_err.apps_error = Some(SourceError::PermissionDenied);
    let log_surface_res = eval(LOG_EXPORT_CONFIGURED, &log_surface_err);
    assert_eq!(log_surface_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        log_surface_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // 319-33: rsyslog_tls: None fails closed as InsufficientEvidence
    let mut rsyslog_none = passing_inputs(now);
    rsyslog_none.databases[0].logsinks.as_mut().unwrap()[0].rsyslog_tls = None;
    assert_eq!(
        eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &rsyslog_none).outcome(),
        Outcome::InsufficientEvidence
    );

    // 319-33: database_supported_version checks options[engine].versions when EOL is None
    let mut db_ver = passing_inputs(now);
    db_ver.databases[0].version_end_of_life = None;
    db_ver.database_options.clear();
    db_ver.databases[0].version = "16".to_owned();
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &db_ver).outcome(),
        Outcome::Passed
    );
    db_ver.databases[0].version = "12".to_owned();
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &db_ver).outcome(),
        Outcome::Failed
    );
    db_ver.database_supported_versions.clear();
    assert_eq!(
        eval(DATABASE_SUPPORTED_VERSION, &db_ver).outcome(),
        Outcome::InsufficientEvidence
    );

    // 319-9: VPC custom isolation records missing-scope gap when droplets list failed
    let mut vpc_gap = passing_inputs(now);
    vpc_gap.vpcs[0].members[0].tags.clear();
    vpc_gap.droplets.clear();
    vpc_gap.droplets_error = Some(SourceError::PermissionDenied);
    let vpc_res = eval(VPC_CUSTOM_ISOLATION, &vpc_gap);
    assert_eq!(vpc_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        vpc_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // 319-34: LB defaults empty type to REGIONAL, skips pure TCP/UDP, checks every HTTPS listener
    let mut lb_inputs = passing_inputs(now);
    lb_inputs.load_balancers = vec![LoadBalancer {
        id: "lb-empty-type".to_owned(),
        name: "default-regional".to_owned(),
        lb_type: String::new(),
        network: String::new(),
        status: "active".to_owned(),
        redirect_http_to_https: false,
        tls_cipher_policy: None,
        tag: None,
        droplet_ids: vec![],
        forwarding_rules: vec![LbForwardingRule {
            entry_protocol: "http".to_owned(),
            entry_port: 80,
            target_protocol: "http".to_owned(),
            target_port: 8080,
            certificate_id: None,
            tls_passthrough: false,
        }],
    }];
    assert_eq!(
        eval(LB_HTTPS_AND_REDIRECT, &lb_inputs).outcome(),
        Outcome::Failed
    );
    // Pure TCP/UDP regional LB is skipped
    lb_inputs.load_balancers[0].forwarding_rules = vec![LbForwardingRule {
        entry_protocol: "tcp".to_owned(),
        entry_port: 9000,
        target_protocol: "tcp".to_owned(),
        target_port: 9000,
        certificate_id: None,
        tls_passthrough: false,
    }];
    assert_eq!(
        eval(LB_HTTPS_AND_REDIRECT, &lb_inputs).outcome(),
        Outcome::Passed
    );
    // Second HTTPS rule without cert or tls_passthrough MUST fail
    lb_inputs.load_balancers[0].forwarding_rules = vec![
        LbForwardingRule {
            entry_protocol: "https".to_owned(),
            entry_port: 443,
            target_protocol: "http".to_owned(),
            target_port: 8080,
            certificate_id: Some("cert-1".to_owned()),
            tls_passthrough: false,
        },
        LbForwardingRule {
            entry_protocol: "https".to_owned(),
            entry_port: 8443,
            target_protocol: "http".to_owned(),
            target_port: 8080,
            certificate_id: None,
            tls_passthrough: false,
        },
    ];
    assert_eq!(
        eval(LB_HTTPS_AND_REDIRECT, &lb_inputs).outcome(),
        Outcome::Failed
    );

    // 319-34: requireEnhancedThreatControl applies ONLY to apps with custom domains
    let mut app_inputs = passing_inputs(now);
    app_inputs.parameters.require_enhanced_threat_control = Some(true);
    app_inputs.apps[0].enhanced_threat_control_enabled = false;
    app_inputs.apps[0].domains = vec![AppDomain {
        domain: "northwind-starter.ondigitalocean.app".to_owned(),
        domain_type: "DEFAULT".to_owned(),
        minimum_tls_version: Some("1.3".to_owned()),
        phase: "ACTIVE".to_owned(),
        certificate_expires_at: Some(now + Duration::days(60)),
    }];
    assert_eq!(
        eval(APP_PLATFORM_TLS_AND_THREAT_CONTROL, &app_inputs).outcome(),
        Outcome::Passed
    );
    app_inputs.apps[0].domains.clear(); // worker-only app
    assert_eq!(
        eval(APP_PLATFORM_TLS_AND_THREAT_CONTROL, &app_inputs).outcome(),
        Outcome::Passed
    );

    // 319-34: cspm_settings_error does NOT degrade coverage when requireBasicWorkloadCoverage is disabled
    let mut cspm_err = passing_inputs(now);
    cspm_err.parameters.require_basic_workload_coverage = Some(false);
    cspm_err.cspm_settings = None;
    cspm_err.cspm_settings_error = Some(SourceError::Unavailable);
    assert_eq!(
        eval(CSPM_RECENT_SCAN_COMPLETED, &cspm_err).outcome(),
        Outcome::Passed
    );
    assert_eq!(
        eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &cspm_err).outcome(),
        Outcome::Passed
    );

    // 319-32 + 319-34 HTTP check: settings.suppressions.meta.total, case-insensitive tier_coverage,
    // and /v2/security/scans error surfaced during IN_PROGRESS
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/security/settings",
        vec![Page::ok(json!({
            "settings": {
                "suppressions": {
                    "resources": [{ "urn": "do:droplet:1" }],
                    "meta": { "page": 1, "pages": 2, "total": 17 }
                }
            },
            "tier_coverage": {
                "BASIC": {
                    "resources": ["do:droplet:201", "do:dbaas:db-prod-1"],
                    "tags": ["prod", "tier-1", "pci"]
                }
            }
        }))],
    );
    fake.set(
        "/v2/security/scans/latest",
        vec![Page::ok(json!({
            "scan": { "id": "scan-running", "status": "IN_PROGRESS", "created_at": now.to_rfc3339() }
        }))],
    );
    fake.set(
        "/v2/security/scans?per_page=200&page=1",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "id": "server_error", "message": "backend error" }),
        )],
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    let collected = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    let settings = collected.cspm_settings.as_ref().expect("cspm settings");
    assert!(settings.has_basic_tier_coverage);
    assert_eq!(settings.basic_covered_workloads, 2);
    assert_eq!(settings.basic_covered_tags, 3);
    assert_eq!(settings.suppressions_count, 17);
    assert_eq!(collected.cspm_scans_error, Some(SourceError::Unavailable));
    let scan_res = eval(CSPM_RECENT_SCAN_COMPLETED, &collected);
    assert_eq!(scan_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        scan_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
}

#[tokio::test]
async fn deadline_bounds_each_http_call_and_preserves_partial_evidence() {
    let fake = FakeDigitalocean::start().await;
    // Stall /v2/certificates well beyond our run deadline so earlier endpoints finish first.
    fake.set_delay(
        "/v2/certificates?per_page=200&page=1",
        std::time::Duration::from_millis(5_000),
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    // Warm up the local mock server task and client connection pool before starting the timed run.
    let _ = client
        .verify_account(&token, Instant::now() + std::time::Duration::from_secs(10))
        .await
        .unwrap();

    let start = Instant::now();
    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            start + std::time::Duration::from_millis(1_000),
        )
        .await;
    assert!(
        start.elapsed() < std::time::Duration::from_millis(3_500),
        "collect must stop at deadline rather than waiting for stalled endpoint"
    );
    // Earlier endpoints succeeded and were preserved instead of discarded!
    assert!(inputs.observed_any());
    assert_eq!(inputs.firewalls_error, None);
    assert_eq!(inputs.firewalls.len(), 1);
    assert_eq!(inputs.certificates_error, Some(SourceError::Unavailable));
}

#[tokio::test]
async fn redirect_refusal_path_segment_validation_and_offline_replay_tamper_detection() {
    // 319-42: HTTP 3xx redirect must be refused (Policy::none())
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/account",
        vec![
            Page::status(StatusCode::FOUND, json!({}))
                .header("Location", &fake.link("/v2/redirect-target")),
        ],
    );
    fake.set(
        "/v2/redirect-target",
        vec![Page::ok(json!({ "account": { "uuid": "evil" } }))],
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    assert_eq!(
        client.verify_account(&token, request_deadline()).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(fake.hits("/v2/redirect-target"), 0);

    // 319-46: build_url rejects empty, ".", and ".." path segments
    for bad in ["", ".", ".."] {
        assert_eq!(
            client.build_url(&["v2", "vpcs", bad, "members"], &[]),
            Err(SourceError::InvalidResponse)
        );
    }

    // 319-42: offline replay tamper detection
    let sha256_digest = |bytes: &[u8]| -> String {
        let hash = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut out = String::from("sha256:");
        for byte in hash.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    };
    let now = Utc::now();
    let inputs = passing_inputs(now);
    let result = eval(FIREWALL_NO_OPEN_ADMIN_PORTS, &inputs);
    let mut bundle = portable::export("northwind", &result).expect("export");
    let raw = serde_json::to_vec(&bundle).expect("serialize");
    let digest = sha256_digest(&raw);
    assert!(portable::verify(raw.as_slice(), &digest, RULES.iter().copied()).is_ok());
    assert!(portable::verify(raw.as_slice(), "sha256:0000", RULES.iter().copied()).is_err());

    // Tamper with outcome inside record -> portable::verify MUST reject even with recomputed digest
    bundle.record["outcome"] = json!("failed");
    let tampered = serde_json::to_vec(&bundle).expect("serialize tampered");
    let tampered_digest = sha256_digest(&tampered);
    assert!(
        portable::verify(tampered.as_slice(), &tampered_digest, RULES.iter().copied()).is_err()
    );
}

#[tokio::test]
async fn empty_envelopes_fail_closed_and_nullable_map_values_decode_safely() {
    let fake = FakeDigitalocean::start().await;
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();

    // Part A1: HTTP 200 `{}` on top-level `required: []` envelopes decodes as empty collections,
    // while required-key endpoints still fail closed with InvalidResponse (F-50).
    for path in [
        "/v2/databases",
        "/v2/databases/options",
        "/v2/kubernetes/options",
        "/v2/monitoring/sinks",
        "/v2/monitoring/alerts?per_page=200&page=1",
        "/v2/insights/alert-rules?per_page=200&page=1",
        "/v2/microvms/mvm-1/access_tokens",
        "/v2/security/secrets?per_page=200&page=1",
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        "/v2/security/settings",
    ] {
        fake.set(path, vec![Page::ok(json!({}))]);
    }
    let inputs = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    // 5 top-level `required: []` endpoints decode cleanly as empty collections
    assert_eq!(inputs.databases_error, None);
    assert!(inputs.databases.is_empty());
    assert_eq!(inputs.doks_options_error, None);
    assert!(inputs.doks_supported_versions.is_empty());
    assert_eq!(inputs.monitoring_sinks_error, None);
    assert!(inputs.monitoring_sinks.is_empty());
    assert_eq!(inputs.microvm_tokens_error, None);
    assert!(inputs.microvms[0].tokens.is_empty());
    assert_eq!(inputs.secrets_error, None);
    assert!(inputs.secrets_metadata.is_empty());
    // Required-key endpoints still fail closed with InvalidResponse
    assert_eq!(
        inputs.database_options_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        inputs.monitoring_alerts_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        inputs.insights_alert_rules_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        inputs.cspm_findings_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        inputs.cspm_settings_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &inputs).outcome(),
        Outcome::InsufficientEvidence
    );

    // Part A2: Remaining 4 `required: []` endpoints (per-cluster firewall/logsink, monitoring
    // destinations, and CSPM affected_resources addressed via `rule_uuid`) decode HTTP 200 `{}`
    // cleanly, while required-key `/v2/databases/{id}/backups` fails closed with InvalidResponse.
    let fake2 = FakeDigitalocean::start().await;
    let client2 = DigitaloceanClient::new(fake2.origin.clone()).unwrap();
    fake2.set(
        "/v2/databases/db-prod-1/firewall",
        vec![Page::ok(json!({}))],
    );
    fake2.set("/v2/databases/db-prod-1/logsink", vec![Page::ok(json!({}))]);
    fake2.set("/v2/databases/db-prod-1/backups", vec![Page::ok(json!({}))]);
    fake2.set(
        "/v2/monitoring/sinks/destinations",
        vec![Page::ok(json!({}))],
    );
    fake2.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-100",
                "status": "COMPLETED",
                "findings": [{
                    "rule_uuid": "rule-1",
                    "name": "Open port",
                    "severity": "CRITICAL",
                    "affected_resources_count": 1
                }]
            }
        }))],
    );
    fake2.set(
        "/v2/security/scans/scan-100/findings/rule-1/affected_resources?per_page=200&page=1",
        vec![Page::ok(json!({}))],
    );
    let inputs2 = client2
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs2.databases[0].firewall_error, None);
    assert_eq!(inputs2.databases[0].firewall_rules, Some(vec![]));
    assert_eq!(inputs2.databases[0].logsink_error, None);
    assert_eq!(inputs2.databases[0].logsinks, Some(vec![]));
    assert_eq!(
        inputs2.databases[0].backups_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(inputs2.monitoring_sinks_error, None);
    assert_eq!(inputs2.cspm_findings_error, None);
    assert_eq!(inputs2.cspm_critical_high_findings.len(), 1);
    assert_eq!(inputs2.cspm_critical_high_findings[0].rule_uuid, "rule-1");
    assert!(
        inputs2.cspm_critical_high_findings[0]
            .affected_resource_urns
            .is_empty()
    );
    assert_eq!(
        fake2.hits(
            "/v2/security/scans/scan-100/findings/rule-1/affected_resources?per_page=200&page=1"
        ),
        1
    );

    // Part B: Nullable BTreeMap values in `options`, `version_availability`, and `tier_coverage`
    // decode safely instead of failing with InvalidResponse
    let fake3 = FakeDigitalocean::start().await;
    let client3 = DigitaloceanClient::new(fake3.origin.clone()).unwrap();
    fake3.set(
        "/v2/databases/options",
        vec![Page::ok(json!({
            "options": {
                "pg": null,
                "mysql": { "versions": ["8"] }
            },
            "version_availability": {
                "pg": null,
                "mysql": [{ "version": "8" }]
            }
        }))],
    );
    fake3.set(
        "/v2/security/settings",
        vec![Page::ok(json!({
            "settings": { "suppressions": null },
            "tier_coverage": {
                "BASIC": null,
                "free": { "resources": [], "tags": [] }
            }
        }))],
    );
    let inputs3 = client3
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs3.database_options_error, None);
    assert_eq!(
        inputs3.database_supported_versions.get("mysql"),
        Some(&vec!["8".to_owned()])
    );
    assert!(!inputs3.database_supported_versions.contains_key("pg"));
    assert_eq!(inputs3.database_options.len(), 1);
    assert_eq!(inputs3.cspm_settings_error, None);
    let settings = inputs3.cspm_settings.as_ref().expect("cspm settings");
    assert!(!settings.has_basic_tier_coverage);
    assert_eq!(settings.suppressions_count, 0);
}

#[tokio::test]
async fn vpc_isolation_enriches_lb_tags_case_insensitive_urns_and_unresolved_defaults() {
    let now = Utc::now();

    // Part A: HTTP collect enriches `do:loadbalancer:` tags and matches URN prefixes case-insensitively
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/vpcs?per_page=200&page=1",
        vec![Page::ok(json!({
            "vpcs": [
                {
                    "id": "vpc-prod-nyc3",
                    "name": "prod-nyc3",
                    "region": "nyc3",
                    "ip_range": "10.20.0.0/20",
                    "default": false,
                    "urn": "do:vpc:vpc-prod-nyc3"
                },
                {
                    "id": "vpc-default-nyc3",
                    "name": "default-nyc3",
                    "region": "nyc3",
                    "ip_range": "10.10.0.0/20",
                    "default": true,
                    "urn": "do:vpc:vpc-default-nyc3"
                }
            ],
            "meta": { "total": 2 }
        }))],
    );
    fake.set(
        "/v2/vpcs/vpc-prod-nyc3/members?per_page=200&page=1",
        vec![Page::ok(json!({
            "members": [{ "urn": "DO:Droplet:201", "name": "web-prod-1" }],
            "meta": { "total": 1 }
        }))],
    );
    fake.set(
        "/v2/vpcs/vpc-default-nyc3/members?per_page=200&page=1",
        vec![Page::ok(json!({
            "members": [{ "urn": "DO:LoadBalancer:lb-prod-1", "name": "web-lb" }],
            "meta": { "total": 1 }
        }))],
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    let collected = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(collected.vpcs[0].members[0].tags, vec!["prod".to_owned()]);
    assert_eq!(collected.vpcs[1].members[0].tags, vec!["prod".to_owned()]);
    assert_eq!(
        eval(VPC_CUSTOM_ISOLATION, &collected).outcome(),
        Outcome::Failed
    );

    // Part B: Load Balancer assigned via droplet_ids resolves prod tags; non-prod tagged LB passes
    let mut lb_by_droplet = passing_inputs(now);
    lb_by_droplet.load_balancers[0].tag = None;
    lb_by_droplet.load_balancers[0].droplet_ids = vec![201];
    lb_by_droplet.vpcs.push(Vpc {
        id: "vpc-default-nyc3".to_owned(),
        name: "default-nyc3".to_owned(),
        region: "nyc3".to_owned(),
        ip_range: "10.10.0.0/20".to_owned(),
        is_default: true,
        urn: "do:vpc:vpc-default-nyc3".to_owned(),
        members: vec![VpcMember {
            urn: "do:loadbalancer:lb-prod-1".to_owned(),
            name: "web-lb".to_owned(),
            tags: vec![],
        }],
    });
    assert_eq!(
        eval(VPC_CUSTOM_ISOLATION, &lb_by_droplet).outcome(),
        Outcome::Failed
    );

    let mut lb_staging = lb_by_droplet.clone();
    lb_staging.load_balancers[0].tag = Some("staging".to_owned());
    lb_staging.load_balancers[0].droplet_ids.clear();
    assert_eq!(
        eval(VPC_CUSTOM_ISOLATION, &lb_staging).outcome(),
        Outcome::Passed
    );

    // Part C: Untagged LB or non-taggable `do:app:` member in default VPC under `productionTags`
    // MUST return InsufficientEvidence with an unresolved-members observation (never Passed)
    let mut lb_untagged = lb_staging.clone();
    lb_untagged.load_balancers[0].tag = None;
    let untagged_res = eval(VPC_CUSTOM_ISOLATION, &lb_untagged);
    assert_eq!(untagged_res.outcome(), Outcome::InsufficientEvidence);
    let has_untagged_note = untagged_res.observations().iter().any(|o| {
        o.key == "vpc-unresolved-members-vpc-default-nyc3"
            && o.detail.contains("do:loadbalancer:lb-prod-1")
    });
    assert!(has_untagged_note, "{:?}", untagged_res.observations());

    let mut app_in_default = passing_inputs(now);
    app_in_default.vpcs.push(Vpc {
        id: "vpc-default-nyc3".to_owned(),
        name: "default-nyc3".to_owned(),
        region: "nyc3".to_owned(),
        ip_range: "10.10.0.0/20".to_owned(),
        is_default: true,
        urn: "do:vpc:vpc-default-nyc3".to_owned(),
        members: vec![VpcMember {
            urn: "do:app:app-1".to_owned(),
            name: "northwind-api".to_owned(),
            tags: vec![],
        }],
    });
    let app_res = eval(VPC_CUSTOM_ISOLATION, &app_in_default);
    assert_eq!(app_res.outcome(), Outcome::InsufficientEvidence);
    let has_app_note = app_res.observations().iter().any(|o| {
        o.key == "vpc-unresolved-members-vpc-default-nyc3" && o.detail.contains("do:app:app-1")
    });
    assert!(has_app_note, "{:?}", app_res.observations());

    // Missing load_balancer:read when resolving a default-VPC LB member records MissingPermission
    let mut lb_missing_scope = lb_by_droplet;
    lb_missing_scope.load_balancers.clear();
    lb_missing_scope.load_balancers_error = Some(SourceError::PermissionDenied);
    let lb_err_res = eval(VPC_CUSTOM_ISOLATION, &lb_missing_scope);
    assert_eq!(lb_err_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        lb_err_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[tokio::test]
async fn cspm_in_progress_missing_timestamp_newest_completed_scan_and_settings_health() {
    let now = Utc::now();

    // Part A: IN_PROGRESS with prior COMPLETED scan missing `created_at` -> InsufficientEvidence
    let mut missing_ts = passing_inputs(now);
    missing_ts.cspm_latest_scan = Some(CspmScan {
        id: "scan-running".to_owned(),
        status: "IN_PROGRESS".to_owned(),
        created_at: Some(now),
    });
    missing_ts.cspm_prior_completed_scan = Some(CspmScan {
        id: "scan-prior-no-ts".to_owned(),
        status: "COMPLETED".to_owned(),
        created_at: None,
    });
    assert_eq!(
        eval(CSPM_RECENT_SCAN_COMPLETED, &missing_ts).outcome(),
        Outcome::InsufficientEvidence
    );

    // Stale prior COMPLETED scan with a real timestamp still fails
    let mut stale_prior = missing_ts.clone();
    stale_prior.cspm_prior_completed_scan = Some(CspmScan {
        id: "scan-prior-stale".to_owned(),
        status: "COMPLETED".to_owned(),
        created_at: Some(now - Duration::days(30)),
    });
    assert_eq!(
        eval(CSPM_RECENT_SCAN_COMPLETED, &stale_prior).outcome(),
        Outcome::Failed
    );

    // Part B: Ascending `/v2/security/scans` listing picks newest COMPLETED scan by `created_at`
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/security/scans/latest",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-running",
                "status": "IN_PROGRESS",
                "created_at": now.to_rfc3339()
            }
        }))],
    );
    fake.set(
        "/v2/security/scans?per_page=200&page=1",
        vec![Page::ok(json!({
            "scans": [
                {
                    "id": "scan-old",
                    "status": "COMPLETED",
                    "created_at": (now - Duration::days(30)).to_rfc3339()
                },
                {
                    "id": "scan-no-ts",
                    "status": "COMPLETED",
                    "created_at": null
                },
                {
                    "id": "scan-fresh",
                    "status": "COMPLETED",
                    "created_at": (now - Duration::hours(6)).to_rfc3339()
                },
                {
                    "id": "scan-running",
                    "status": "IN_PROGRESS",
                    "created_at": now.to_rfc3339()
                }
            ],
            "meta": { "total": 4 }
        }))],
    );
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    let collected = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(
        collected
            .cspm_prior_completed_scan
            .as_ref()
            .map(|s| s.id.as_str()),
        Some("scan-fresh")
    );
    assert_eq!(
        eval(CSPM_RECENT_SCAN_COMPLETED, &collected).outcome(),
        Outcome::Passed
    );

    // Part C (319-67): `cspm_settings_error` degrades primary health ONLY when
    // `require_basic_workload_coverage == Some(true)`
    let mut settings_err = passing_inputs(now);
    settings_err.cspm_settings = None;
    settings_err.cspm_settings_error = Some(SourceError::Unavailable);

    settings_err.parameters.require_basic_workload_coverage = Some(false);
    assert!(settings_err.primary_errors().is_empty());
    assert_eq!(settings_err.health().state, HealthState::Verified);

    settings_err.parameters.require_basic_workload_coverage = None;
    assert!(settings_err.primary_errors().is_empty());
    assert_eq!(settings_err.health().state, HealthState::Verified);

    settings_err.parameters.require_basic_workload_coverage = Some(true);
    assert_eq!(
        settings_err.primary_errors(),
        vec![SourceError::Unavailable]
    );
    let degraded = settings_err.health();
    assert_eq!(degraded.state, HealthState::Degraded);
    assert_eq!(degraded.reason, Some(CoverageReason::SourceUnavailable));
}

// ============================================================================
// 5. Connector facts audit (IAN-548) behavior tests: F-11..F-16, F-46..F-53, F-87
// ============================================================================

#[tokio::test]
async fn f11_valkey_and_redis_rdb_pass_without_calling_backups_endpoint() {
    let now = Utc::now();

    // (a) Unit tests: valkey & redis with persistence="rdb" and backups=None NEVER pass alone
    //     (InsufficientEvidence when zero off-cluster backup-capable clusters exist), PASS in a
    //     mixed workspace alongside PG with a recent off-cluster backup, FAIL on "off", and
    //     return InsufficientEvidence for unrecognized/None & kafka.
    type PersistenceCase = (&'static str, fn(&mut DatabaseCluster, Option<&str>));
    let persistence_cases: &[PersistenceCase] = &[
        ("valkey", |db, val| {
            db.valkey_persistence = val.map(str::to_owned);
            db.redis_persistence = None;
        }),
        ("redis", |db, val| {
            db.redis_persistence = val.map(str::to_owned);
            db.valkey_persistence = None;
        }),
    ];
    for &(engine, set_persistence) in persistence_cases {
        let mut cache_only_inputs = passing_inputs(now);
        cache_only_inputs.databases[0].engine = engine.to_owned();
        cache_only_inputs.databases[0].backups = None;
        cache_only_inputs.databases[0].backups_error = None;
        set_persistence(&mut cache_only_inputs.databases[0], Some("rdb"));
        let cache_only_res = eval(DATABASE_BACKUPS_PRESENT, &cache_only_inputs);
        assert_eq!(
            cache_only_res.outcome(),
            Outcome::InsufficientEvidence,
            "{engine}-only rdb must NOT pass off-cluster backup rule alone"
        );
        assert_eq!(
            cache_only_res.collection().coverage.state(),
            CoverageState::Complete
        );
        let bak_obs = cache_only_res
            .observations()
            .iter()
            .find(|o| o.key == "db-bak-db-prod-1")
            .expect("expected db-bak-db-prod-1 observation");
        assert!(bak_obs.detail.contains("in-cluster RDB"));
        assert!(bak_obs.detail.contains("/backups"));
        assert!(
            cache_only_res
                .observations()
                .iter()
                .any(|o| o.key == "db-bak-no-off-cluster")
        );
        assert_replayable(&cache_only_res);

        // Mixed workspace: PG with recent off-cluster backup + Valkey/Redis rdb PASSES.
        let mut mixed_inputs = passing_inputs(now);
        let mut cache_cluster = cache_only_inputs.databases[0].clone();
        cache_cluster.id = format!("db-{engine}-1");
        cache_cluster.name = format!("cache-{engine}");
        mixed_inputs.databases.push(cache_cluster);
        let mixed_res = eval(DATABASE_BACKUPS_PRESENT, &mixed_inputs);
        assert_eq!(
            mixed_res.outcome(),
            Outcome::Passed,
            "mixed PG + {engine} rdb workspace should pass"
        );
        assert_eq!(
            mixed_res.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_replayable(&mixed_res);

        let mut off_inputs = cache_only_inputs.clone();
        set_persistence(&mut off_inputs.databases[0], Some("off"));
        let off_res = eval(DATABASE_BACKUPS_PRESENT, &off_inputs);
        assert_eq!(off_res.outcome(), Outcome::Failed, "{engine} off must fail");
        assert_replayable(&off_res);

        let mut mixed_off = mixed_inputs.clone();
        set_persistence(&mut mixed_off.databases[1], Some("off"));
        let mixed_off_res = eval(DATABASE_BACKUPS_PRESENT, &mixed_off);
        assert_eq!(
            mixed_off_res.outcome(),
            Outcome::Failed,
            "mixed PG + {engine} off must fail"
        );
        assert_replayable(&mixed_off_res);

        for unknown_val in [None, Some("aof")] {
            let mut unk_inputs = mixed_inputs.clone();
            set_persistence(&mut unk_inputs.databases[1], unknown_val);
            let unk_res = eval(DATABASE_BACKUPS_PRESENT, &unk_inputs);
            assert_eq!(
                unk_res.outcome(),
                Outcome::InsufficientEvidence,
                "{engine} {unknown_val:?} must be InsufficientEvidence"
            );
            assert_replayable(&unk_res);
        }
    }

    let mut kafka = passing_inputs(now);
    kafka.databases[0].engine = "kafka".to_owned();
    kafka.databases[0].backups = None;
    kafka.databases[0].backups_error = None;
    let kafka_res = eval(DATABASE_BACKUPS_PRESENT, &kafka);
    assert_eq!(kafka_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        !kafka_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&kafka_res);

    // (b) Fake-HTTP test: collector NEVER requests `/v2/databases/{id}/backups` for valkey, redis, or kafka.
    let fake = FakeDigitalocean::start().await;
    fake.set(
        "/v2/databases",
        vec![Page::ok(json!({
            "databases": [
                {
                    "id": "db-valkey-1",
                    "name": "cache-valkey",
                    "engine": "valkey",
                    "version": "8",
                    "region": "nyc3",
                    "num_nodes": 2,
                    "connection": { "ssl": true },
                    "standby_connection": { "ssl": true },
                    "maintenance_window": { "day": "sunday", "hour": "03:00:00" }
                },
                {
                    "id": "db-redis-1",
                    "name": "cache-redis",
                    "engine": "redis",
                    "version": "7",
                    "region": "nyc3",
                    "num_nodes": 2,
                    "connection": { "ssl": true },
                    "standby_connection": { "ssl": true },
                    "maintenance_window": { "day": "sunday", "hour": "03:00:00" }
                },
                {
                    "id": "db-kafka-1",
                    "name": "events-kafka",
                    "engine": "kafka",
                    "version": "3.7",
                    "region": "nyc3",
                    "num_nodes": 3,
                    "connection": { "ssl": true },
                    "maintenance_window": { "day": "sunday", "hour": "03:00:00" }
                }
            ]
        }))],
    );
    for (id, cfg) in [
        (
            "db-valkey-1",
            json!({ "valkey_ssl": true, "valkey_persistence": "rdb" }),
        ),
        (
            "db-redis-1",
            json!({ "redis_ssl": true, "redis_persistence": "rdb" }),
        ),
        ("db-kafka-1", json!({})),
    ] {
        fake.set(
            &format!("/v2/databases/{id}/firewall"),
            vec![Page::ok(
                json!({ "rules": [{ "type": "droplet", "value": "201" }] }),
            )],
        );
        fake.set(
            &format!("/v2/databases/{id}/config"),
            vec![Page::ok(json!({ "config": cfg }))],
        );
        fake.set(
            &format!("/v2/databases/{id}/logsink"),
            vec![Page::ok(json!({ "sinks": [] }))],
        );
        fake.set(
            &format!("/v2/databases/{id}/backups"),
            vec![Page::status(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "id": "unsupported", "message": "backups not supported" }),
            )],
        );
    }

    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let token = AccessToken::parse(TOKEN).unwrap();
    let collected = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(fake.hits("/v2/databases/db-valkey-1/backups"), 0);
    assert_eq!(fake.hits("/v2/databases/db-redis-1/backups"), 0);
    assert_eq!(fake.hits("/v2/databases/db-kafka-1/backups"), 0);
    assert_eq!(collected.databases.len(), 3);
    for db in &collected.databases {
        assert_eq!(db.backups, None);
        assert_eq!(db.backups_error, None);
    }

    // With only the valkey + redis clusters (zero off-cluster backup-capable clusters), rule
    // evaluates to InsufficientEvidence; pairing with a backed-up PG cluster passes end-to-end
    // without calling /backups on Valkey or Redis.
    let mut cache_only = collected;
    cache_only.databases.retain(|db| db.engine != "kafka");
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &cache_only).outcome(),
        Outcome::InsufficientEvidence
    );

    let mut mixed_e2e = cache_only;
    mixed_e2e
        .databases
        .push(passing_inputs(now).databases[0].clone());
    assert_eq!(
        eval(DATABASE_BACKUPS_PRESENT, &mixed_e2e).outcome(),
        Outcome::Passed
    );
}

#[test]
fn f12_database_supported_version_prefers_eol_over_eoa_options_list() {
    let now = Utc::now();

    // 1. Cluster version absent from options.<engine>.versions (past EOA) with EOL > observed_at + warning_days -> PASS
    let mut post_eoa = passing_inputs(now);
    post_eoa.databases[0].version = "14".to_owned();
    post_eoa.databases[0].version_end_of_availability = Some(now - Duration::days(30));
    post_eoa.databases[0].version_end_of_life = Some(now + Duration::days(180));
    post_eoa
        .database_supported_versions
        .insert("pg".to_owned(), vec!["15".to_owned(), "16".to_owned()]);
    post_eoa.parameters.eol_warning_days = Some(30);
    let pass_res = eval(DATABASE_SUPPORTED_VERSION, &post_eoa);
    assert_eq!(pass_res.outcome(), Outcome::Passed);
    let ver_obs = pass_res
        .observations()
        .iter()
        .find(|o| o.key == "db-ver-db-prod-1")
        .expect("db-ver-db-prod-1 observation");
    assert!(ver_obs.detail.contains("in_supported_options=false"));
    assert!(ver_obs.detail.contains("past EOA"));
    assert_replayable(&pass_res);

    // 2. Cluster within eolWarningDays of EOL -> FAIL
    let mut near_eol = post_eoa.clone();
    near_eol.databases[0].version_end_of_life = Some(now + Duration::days(10));
    let near_res = eval(DATABASE_SUPPORTED_VERSION, &near_eol);
    assert_eq!(near_res.outcome(), Outcome::Failed);
    assert_replayable(&near_res);

    // 3. Cluster with eol=None and absent from options.<engine>.versions -> FAIL
    let mut no_eol = post_eoa.clone();
    no_eol.databases[0].version_end_of_life = None;
    no_eol.database_options.clear();
    let fallback_res = eval(DATABASE_SUPPORTED_VERSION, &no_eol);
    assert_eq!(fallback_res.outcome(), Outcome::Failed);
    assert_replayable(&fallback_res);

    // 4. Huge eolWarningDays still guarded via checked_future_cutoff -> InsufficientEvidence
    let mut overflow = post_eoa;
    overflow.parameters.eol_warning_days = Some(u32::MAX);
    let ov_res = eval(DATABASE_SUPPORTED_VERSION, &overflow);
    assert_eq!(ov_res.outcome(), Outcome::InsufficientEvidence);
    assert_replayable(&ov_res);
}

#[test]
fn f13_monitoring_and_insights_alerts_isolate_droplet_and_database_types_and_require_agent() {
    let now = Utc::now();

    // (a) Classic `v1/dbaas/*`, `v1/insights/lbaas/*`, or Autoscale Pool `v1/droplet/autoscale_alerts/*`
    //     policy with shared "prod" tag or unscoped must NOT cover standalone Droplets.
    for (alert_type, tags) in [
        ("v1/dbaas/alerts/cpu_alerts", vec!["prod".to_owned()]),
        ("v1/dbaas/alerts/cpu_alerts", vec![]),
        (
            "v1/insights/lbaas/avg_cpu_utilization_percent",
            vec!["prod".to_owned()],
        ),
        ("v1/insights/lbaas/avg_cpu_utilization_percent", vec![]),
        (
            "v1/droplet/autoscale_alerts/scale_up",
            vec!["prod".to_owned()],
        ),
        ("v1/droplet/autoscale_alerts/scale_up", vec![]),
    ] {
        let mut inputs = passing_inputs(now);
        inputs.parameters.required_alert_types = None;
        inputs.insights_alert_rules.clear();
        inputs.monitoring_alerts = vec![
            MonitoringAlertPolicy {
                uuid: "cross-pol".to_owned(),
                description: "Non-droplet policy".to_owned(),
                alert_type: alert_type.to_owned(),
                enabled: true,
                entities: vec![],
                tags,
                has_notification_target: true,
            },
            MonitoringAlertPolicy {
                uuid: "db-pol".to_owned(),
                description: "DB policy".to_owned(),
                alert_type: "v1/dbaas/alerts/cpu_alerts".to_owned(),
                enabled: true,
                entities: vec!["db-prod-1".to_owned()],
                tags: vec![],
                has_notification_target: true,
            },
        ];
        let res = eval(MONITORING_ALERT_POLICIES_ACTIVE, &inputs);
        assert_eq!(
            res.outcome(),
            Outcome::Failed,
            "classic policy {alert_type} must not cover Droplet"
        );
        let droplet_obs = res
            .observations()
            .iter()
            .find(|o| o.key == "alert-droplet-201")
            .expect("alert-droplet-201");
        assert!(droplet_obs.detail.contains("classic_covered=false"));
    }

    // (b) Classic `v1/insights/droplet/*` or `v1/insights/lbaas/*` with shared "prod" tag or
    //     unscoped must NOT cover Managed Databases.
    for (alert_type, tags) in [
        ("v1/insights/droplet/cpu", vec!["prod".to_owned()]),
        ("v1/insights/droplet/cpu", vec![]),
        (
            "v1/insights/lbaas/avg_cpu_utilization_percent",
            vec!["prod".to_owned()],
        ),
    ] {
        let mut inputs = passing_inputs(now);
        inputs.parameters.required_alert_types = None;
        inputs.insights_alert_rules.clear();
        inputs.monitoring_alerts = vec![
            MonitoringAlertPolicy {
                uuid: "droplet-pol".to_owned(),
                description: "Droplet policy".to_owned(),
                alert_type: "v1/insights/droplet/cpu".to_owned(),
                enabled: true,
                entities: vec!["201".to_owned()],
                tags: vec![],
                has_notification_target: true,
            },
            MonitoringAlertPolicy {
                uuid: "wrong-db-pol".to_owned(),
                description: "Non-DB policy".to_owned(),
                alert_type: alert_type.to_owned(),
                enabled: true,
                entities: vec![],
                tags,
                has_notification_target: true,
            },
        ];
        let res = eval(MONITORING_ALERT_POLICIES_ACTIVE, &inputs);
        assert_eq!(
            res.outcome(),
            Outcome::Failed,
            "classic policy {alert_type} must not cover Database"
        );
        let db_obs = res
            .observations()
            .iter()
            .find(|o| o.key == "alert-db-db-prod-1")
            .expect("alert-db-db-prod-1");
        assert!(db_obs.detail.contains("classic_covered=false"));
    }

    // (c) Insights `do.droplets.*` rule requires Droplet `monitoring` feature (`has_agent == true`)
    //     and must NOT cover Managed Databases.
    let mut no_agent = passing_inputs(now);
    no_agent.parameters.required_alert_types = None;
    no_agent.droplets[0].features = vec!["backups".to_owned()]; // no "monitoring"
    no_agent.monitoring_alerts = vec![MonitoringAlertPolicy {
        uuid: "db-pol".to_owned(),
        description: "DB policy".to_owned(),
        alert_type: "v1/dbaas/alerts/cpu_alerts".to_owned(),
        enabled: true,
        entities: vec!["db-prod-1".to_owned()],
        tags: vec![],
        has_notification_target: true,
    }];
    no_agent.insights_alert_rules = vec![InsightsAlertRule {
        uuid: "ins-drop".to_owned(),
        name: "Insights droplet CPU".to_owned(),
        status: "ALERT_RULE_STATUS_ACTIVE".to_owned(),
        alert_type: "do.droplets.cpu_utilization".to_owned(),
        resource_urns: vec!["do:droplet:201".to_owned()],
        tags: vec![],
        has_notification_channel: true,
    }];
    let no_agent_res = eval(MONITORING_ALERT_POLICIES_ACTIVE, &no_agent);
    assert_eq!(no_agent_res.outcome(), Outcome::Failed);
    let drop_obs = no_agent_res
        .observations()
        .iter()
        .find(|o| o.key == "alert-droplet-201")
        .expect("alert-droplet-201");
    assert!(drop_obs.detail.contains("monitoring_feature=false"));
    assert!(drop_obs.detail.contains("insights_covered=false"));

    // Unscoped `do.droplets.*` does NOT cover Managed Database
    let mut drop_only_insights = passing_inputs(now);
    drop_only_insights.parameters.required_alert_types = None;
    drop_only_insights.monitoring_alerts.clear();
    drop_only_insights.insights_alert_rules = vec![InsightsAlertRule {
        uuid: "ins-drop-all".to_owned(),
        name: "All droplets".to_owned(),
        status: "ALERT_RULE_STATUS_ACTIVE".to_owned(),
        alert_type: "do.droplets.cpu_utilization".to_owned(),
        resource_urns: vec![],
        tags: vec![],
        has_notification_channel: true,
    }];
    let drop_only_res = eval(MONITORING_ALERT_POLICIES_ACTIVE, &drop_only_insights);
    assert_eq!(drop_only_res.outcome(), Outcome::Failed);
    let db_obs = drop_only_res
        .observations()
        .iter()
        .find(|o| o.key == "alert-db-db-prod-1")
        .expect("alert-db-db-prod-1");
    assert!(db_obs.detail.contains("insights_covered=false"));

    // (d) Insights `do.databases.*` covers Database but NOT Droplet; pairing both passes!
    let mut db_only_insights = passing_inputs(now);
    db_only_insights.parameters.required_alert_types = None;
    db_only_insights.monitoring_alerts.clear();
    db_only_insights.insights_alert_rules = vec![InsightsAlertRule {
        uuid: "ins-db-all".to_owned(),
        name: "All DBs".to_owned(),
        status: "ALERT_RULE_STATUS_ACTIVE".to_owned(),
        alert_type: "do.databases.cpu_usage".to_owned(),
        resource_urns: vec![],
        tags: vec![],
        has_notification_channel: true,
    }];
    let db_only_res = eval(MONITORING_ALERT_POLICIES_ACTIVE, &db_only_insights);
    assert_eq!(db_only_res.outcome(), Outcome::Failed);
    assert!(
        db_only_res
            .observations()
            .iter()
            .find(|o| o.key == "alert-db-db-prod-1")
            .unwrap()
            .detail
            .contains("insights_covered=true")
    );
    assert!(
        db_only_res
            .observations()
            .iter()
            .find(|o| o.key == "alert-droplet-201")
            .unwrap()
            .detail
            .contains("insights_covered=false")
    );

    db_only_insights
        .insights_alert_rules
        .push(InsightsAlertRule {
            uuid: "ins-drop-1".to_owned(),
            name: "Droplet CPU".to_owned(),
            status: "ALERT_RULE_STATUS_ACTIVE".to_owned(),
            alert_type: "do.droplets.cpu_utilization".to_owned(),
            resource_urns: vec!["do:droplet:201".to_owned()],
            tags: vec![],
            has_notification_channel: true,
        });
    assert_eq!(
        eval(MONITORING_ALERT_POLICIES_ACTIVE, &db_only_insights).outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn f14_cspm_paginates_without_links_and_uses_rule_uuid_without_suppressed_skip() {
    let now = Utc::now();
    let recent = (now - Duration::hours(2)).to_rfc3339();
    let token = AccessToken::parse(TOKEN).unwrap();

    // (a) Links-less multi-page pagination: 200 findings on page=1 + 1 on page=2, no `links`/`meta`
    //     and no `uuid`/`suppressed`, plus multi-page links-less `affected_resources` via `rule_uuid`.
    let fake = FakeDigitalocean::start().await;
    let page1_findings: Vec<serde_json::Value> = (0..200_usize)
        .map(|i| {
            json!({
                "rule_uuid": format!("rule-{i:03}"),
                "name": format!("Finding {i:03}"),
                "severity": "CRITICAL",
                "affected_resources_count": 1,
                "found_at": recent
            })
        })
        .collect();
    let page2_findings = vec![json!({
        "rule_uuid": "rule-200",
        "name": "Finding 200",
        "severity": "CRITICAL",
        "affected_resources_count": 1,
        "found_at": recent
    })];
    fake.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-100",
                "status": "COMPLETED",
                "created_at": recent,
                "findings": page1_findings
            }
        }))],
    );
    fake.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=2",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-100",
                "status": "COMPLETED",
                "created_at": recent,
                "findings": page2_findings
            }
        }))],
    );
    fake.set(
        "/v2/security/scans/latest?severity=HIGH&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-100",
                "status": "COMPLETED",
                "created_at": recent,
                "findings": []
            }
        }))],
    );
    let res_page1: Vec<serde_json::Value> = (0..200_usize)
        .map(|i| json!({ "urn": format!("do:droplet:{i}") }))
        .collect();
    fake.set(
        "/v2/security/scans/scan-100/findings/rule-000/affected_resources?per_page=200&page=1",
        vec![Page::ok(json!({ "affected_resources": res_page1 }))],
    );
    fake.set(
        "/v2/security/scans/scan-100/findings/rule-000/affected_resources?per_page=200&page=2",
        vec![Page::ok(json!({
            "affected_resources": [{ "urn": "do:droplet:200" }]
        }))],
    );
    for i in 1..=200_usize {
        fake.set(
            &format!(
                "/v2/security/scans/scan-100/findings/rule-{i:03}/affected_resources?per_page=200&page=1"
            ),
            vec![Page::ok(json!({ "affected_resources": [] }))],
        );
    }

    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
    let collected = client
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(collected.cspm_findings_error, None);
    assert_eq!(collected.cspm_critical_high_findings.len(), 201);
    assert_eq!(
        collected.cspm_critical_high_findings[0].rule_uuid,
        "rule-000"
    );
    assert_eq!(collected.cspm_critical_high_findings[0].uuid, "rule-000");
    assert_eq!(
        collected.cspm_critical_high_findings[0]
            .affected_resource_urns
            .len(),
        201
    );
    assert_eq!(
        fake.hits("/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=2"),
        1
    );
    assert_eq!(
        fake.hits(
            "/v2/security/scans/scan-100/findings/rule-000/affected_resources?per_page=200&page=2"
        ),
        1
    );

    // (b) Stuck-page server returning identical 200 items on page=2 stops with PaginationGap.
    let fake_stuck = FakeDigitalocean::start().await;
    let stuck_page = Page::ok(json!({
        "scan": {
            "id": "scan-100",
            "status": "COMPLETED",
            "created_at": recent,
            "findings": page1_findings
        }
    }));
    fake_stuck.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![stuck_page.clone()],
    );
    fake_stuck.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=2",
        vec![stuck_page],
    );
    fake_stuck.set(
        "/v2/security/scans/latest?severity=HIGH&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": { "id": "scan-100", "status": "COMPLETED", "created_at": recent, "findings": [] }
        }))],
    );
    for i in 0..200_usize {
        fake_stuck.set(
            &format!(
                "/v2/security/scans/scan-100/findings/rule-{i:03}/affected_resources?per_page=200&page=1"
            ),
            vec![Page::ok(json!({ "affected_resources": [] }))],
        );
    }
    let client_stuck = DigitaloceanClient::new(fake_stuck.origin.clone()).unwrap();
    let stuck_inputs = client_stuck
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(
        stuck_inputs.cspm_findings_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(stuck_inputs.cspm_critical_high_findings.len(), 200);
    assert_eq!(
        fake_stuck.hits("/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=3"),
        0
    );

    // (c) Findings with empty/whitespace-only `rule_uuid` are NOT collapsed and produce unique
    //     indexed observation keys, while padded `scan.id` and `rule_uuid` are trimmed before URL
    //     interpolation and observation keying.
    let fake_empty = FakeDigitalocean::start().await;
    fake_empty.set(
        "/v2/security/scans/latest",
        vec![Page::ok(json!({
            "scan": {
                "id": " scan-100 ",
                "status": "COMPLETED",
                "created_at": recent
            }
        }))],
    );
    fake_empty.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": " scan-100 ",
                "status": "COMPLETED",
                "created_at": recent,
                "findings": [
                    {
                        "rule_uuid": "",
                        "name": "Finding without UUID A",
                        "severity": "CRITICAL",
                        "affected_resources_count": 1,
                        "found_at": recent
                    },
                    {
                        "rule_uuid": "   ",
                        "name": "Finding with whitespace UUID B",
                        "severity": "CRITICAL",
                        "affected_resources_count": 2,
                        "found_at": recent
                    },
                    {
                        "rule_uuid": " rule-padded ",
                        "name": "Finding with padded UUID",
                        "severity": "CRITICAL",
                        "affected_resources_count": 1,
                        "found_at": recent
                    }
                ]
            }
        }))],
    );
    fake_empty.set(
        "/v2/security/scans/latest?severity=HIGH&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": { "id": " scan-100 ", "status": "COMPLETED", "created_at": recent, "findings": [] }
        }))],
    );
    fake_empty.set(
        "/v2/security/scans/scan-100/findings/rule-padded/affected_resources?per_page=200&page=1",
        vec![Page::ok(json!({
            "affected_resources": [{ "urn": "do:droplet:201" }]
        }))],
    );
    let client_empty = DigitaloceanClient::new(fake_empty.origin.clone()).unwrap();
    let empty_key_inputs = client_empty
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(empty_key_inputs.cspm_findings_error, None);
    assert_eq!(
        empty_key_inputs
            .cspm_latest_scan
            .as_ref()
            .map(|s| s.id.as_str()),
        Some("scan-100")
    );
    assert_eq!(
        fake_empty.hits(
            "/v2/security/scans/scan-100/findings/rule-padded/affected_resources?per_page=200&page=1"
        ),
        1
    );
    assert_eq!(empty_key_inputs.cspm_critical_high_findings.len(), 3);
    let empty_eval = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &empty_key_inputs);
    assert_eq!(empty_eval.outcome(), Outcome::Failed);
    assert!(
        empty_eval
            .observations()
            .iter()
            .any(|o| o.key == "cspm-finding-0")
    );
    assert!(
        empty_eval
            .observations()
            .iter()
            .any(|o| o.key == "cspm-finding-1")
    );
    assert!(
        empty_eval
            .observations()
            .iter()
            .any(|o| o.key == "cspm-finding-rule-padded")
    );
    assert_replayable(&empty_eval);

    // Whitespace-only `scan.id` skips affected_resources calls cleanly (never requests `%20` segments).
    let fake_blank_scan = FakeDigitalocean::start().await;
    fake_blank_scan.set(
        "/v2/security/scans/latest",
        vec![Page::ok(json!({
            "scan": { "id": "   ", "status": "COMPLETED", "created_at": recent }
        }))],
    );
    fake_blank_scan.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": "   ",
                "status": "COMPLETED",
                "created_at": recent,
                "findings": [{
                    "rule_uuid": "rule-ws-scan",
                    "name": "Finding under blank scan ID",
                    "severity": "CRITICAL",
                    "affected_resources_count": 1,
                    "found_at": recent
                }]
            }
        }))],
    );
    fake_blank_scan.set(
        "/v2/security/scans/latest?severity=HIGH&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": { "id": "   ", "status": "COMPLETED", "created_at": recent, "findings": [] }
        }))],
    );
    let client_blank = DigitaloceanClient::new(fake_blank_scan.origin.clone()).unwrap();
    let blank_scan_inputs = client_blank
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(blank_scan_inputs.cspm_findings_error, None);
    assert_eq!(
        blank_scan_inputs
            .cspm_latest_scan
            .as_ref()
            .map(|s| s.id.as_str()),
        Some("")
    );
    assert_eq!(
        fake_blank_scan.hits(
            "/v2/security/scans/%20%20%20/findings/rule-ws-scan/affected_resources?per_page=200&page=1"
        ),
        0
    );

    // (d) Evaluator trims deserialized padded `finding.uuid` and no longer skips findings even if
    //     a legacy receipt had `suppressed: true`.
    let mut legacy = passing_inputs(now);
    legacy.cspm_critical_high_findings = vec![
        CspmFinding {
            uuid: " rule-legacy ".to_owned(),
            rule_uuid: "rule-legacy".to_owned(),
            name: "Legacy critical finding".to_owned(),
            severity: "CRITICAL".to_owned(),
            affected_resources_count: 1,
            found_at: Some(now - Duration::days(2)),
            suppressed: true,
            affected_resource_urns: vec!["do:droplet:201".to_owned()],
        },
        CspmFinding {
            uuid: "   ".to_owned(),
            rule_uuid: String::new(),
            name: "Whitespace UUID finding".to_owned(),
            severity: "HIGH".to_owned(),
            affected_resources_count: 1,
            found_at: Some(now - Duration::days(2)),
            suppressed: false,
            affected_resource_urns: vec![],
        },
    ];
    let legacy_res = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &legacy);
    assert_eq!(legacy_res.outcome(), Outcome::Failed);
    assert!(!legacy_res.description().contains("unsuppressed"));
    assert!(
        legacy_res
            .observations()
            .iter()
            .any(|o| o.key == "cspm-finding-rule-legacy")
    );
    assert!(
        legacy_res
            .observations()
            .iter()
            .any(|o| o.key == "cspm-finding-1")
    );
    assert_replayable(&legacy_res);
}

#[test]
fn f15_database_ha_enforces_engine_specific_node_minimums_and_edition_gates() {
    let now = Utc::now();

    // (a) advanced_mysql: 3 nodes without standby_connection -> Passed; 1 node -> Failed
    let mut adv_mysql_ok = passing_inputs(now);
    adv_mysql_ok.databases[0].engine = "advanced_mysql".to_owned();
    adv_mysql_ok.databases[0].num_nodes = 3;
    adv_mysql_ok.databases[0].has_standby_connection = false;
    assert_eq!(
        eval(DATABASE_HIGH_AVAILABILITY, &adv_mysql_ok).outcome(),
        Outcome::Passed
    );

    let mut adv_mysql_fail = adv_mysql_ok.clone();
    adv_mysql_fail.databases[0].num_nodes = 1;
    let adv_mysql_fail_res = eval(DATABASE_HIGH_AVAILABILITY, &adv_mysql_fail);
    assert_eq!(adv_mysql_fail_res.outcome(), Outcome::Failed);
    let obs_detail = &adv_mysql_fail_res
        .observations()
        .iter()
        .find(|o| o.key == "db-ha-db-prod-1")
        .unwrap()
        .detail;
    assert!(obs_detail.contains("3-node consensus"));
    assert!(!obs_detail.contains("standby_connection"));

    // (b) mongodb, kafka, opensearch: 3 nodes without standby_connection -> Passed;
    //     1 or 2 nodes -> InsufficientEvidence (OutOfLicence) without "Advanced Edition"
    for engine in ["mongodb", "kafka", "opensearch"] {
        let mut ok = passing_inputs(now);
        ok.databases[0].engine = engine.to_owned();
        ok.databases[0].num_nodes = 3;
        ok.databases[0].has_standby_connection = false;
        assert_eq!(
            eval(DATABASE_HIGH_AVAILABILITY, &ok).outcome(),
            Outcome::Passed,
            "{engine} with 3 nodes should pass"
        );

        for low_nodes in [1_u32, 2_u32] {
            let mut low = ok.clone();
            low.databases[0].num_nodes = low_nodes;
            let res = eval(DATABASE_HIGH_AVAILABILITY, &low);
            assert_eq!(
                res.outcome(),
                Outcome::InsufficientEvidence,
                "{engine} with {low_nodes} node(s) should be OutOfLicence"
            );
            assert!(
                res.collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::OutOfLicence)
            );
            let detail = &res
                .observations()
                .iter()
                .find(|o| o.key == "db-ha-db-prod-1")
                .unwrap()
                .detail;
            assert!(!detail.contains("Advanced Edition"));
        }
    }

    // (c) valkey & redis: 2 nodes + standby_connection -> Passed; 1 node -> OutOfLicence without "Advanced Edition"
    for engine in ["valkey", "redis"] {
        let mut ok = passing_inputs(now);
        ok.databases[0].engine = engine.to_owned();
        ok.databases[0].num_nodes = 2;
        ok.databases[0].has_standby_connection = true;
        assert_eq!(
            eval(DATABASE_HIGH_AVAILABILITY, &ok).outcome(),
            Outcome::Passed
        );

        let mut single = ok.clone();
        single.databases[0].num_nodes = 1;
        single.databases[0].has_standby_connection = false;
        let res = eval(DATABASE_HIGH_AVAILABILITY, &single);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
        let detail = &res
            .observations()
            .iter()
            .find(|o| o.key == "db-ha-db-prod-1")
            .unwrap()
            .detail;
        assert!(!detail.contains("Advanced Edition"));
    }

    // (d) advanced_pg 1 node -> Failed; standard pg & mysql 1 node -> OutOfLicence mentioning Advanced Edition
    let mut adv_pg_1 = passing_inputs(now);
    adv_pg_1.databases[0].engine = "advanced_pg".to_owned();
    adv_pg_1.databases[0].num_nodes = 1;
    adv_pg_1.databases[0].has_standby_connection = false;
    assert_eq!(
        eval(DATABASE_HIGH_AVAILABILITY, &adv_pg_1).outcome(),
        Outcome::Failed
    );

    for std_engine in ["pg", "mysql"] {
        let mut std_db = passing_inputs(now);
        std_db.databases[0].engine = std_engine.to_owned();
        std_db.databases[0].num_nodes = 1;
        std_db.databases[0].has_standby_connection = false;
        let res = eval(DATABASE_HIGH_AVAILABILITY, &std_db);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
        let detail = &res
            .observations()
            .iter()
            .find(|o| o.key == "db-ha-db-prod-1")
            .unwrap()
            .detail;
        assert!(detail.contains("Advanced Edition"));
    }

    // (e) Unknown engine string -> InsufficientEvidence WITHOUT OutOfLicence
    let mut unknown = passing_inputs(now);
    unknown.databases[0].engine = "future_engine".to_owned();
    unknown.databases[0].num_nodes = 1;
    unknown.databases[0].has_standby_connection = false;
    let unk_res = eval(DATABASE_HIGH_AVAILABILITY, &unknown);
    assert_eq!(unk_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        !unk_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&unk_res);
}

#[test]
fn f16_doks_supported_version_matches_major_minor_release() {
    let now = Utc::now();

    // Earlier patch of a supported minor release -> Passed
    let mut earlier_patch = passing_inputs(now);
    earlier_patch.doks_supported_versions = vec!["1.32.2-do.0".to_owned()];
    earlier_patch.doks_clusters[0].version = "1.32.0-do.0".to_owned();
    let pass_res = eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &earlier_patch);
    assert_eq!(pass_res.outcome(), Outcome::Passed);
    let ver_obs = pass_res
        .observations()
        .iter()
        .find(|o| o.key == "doks-ver-doks-prod-1")
        .expect("doks-ver-doks-prod-1");
    assert!(ver_obs.detail.contains("patch_update_available"));
    assert_replayable(&pass_res);

    // EOL minor release -> Failed
    let mut eol_minor = earlier_patch.clone();
    eol_minor.doks_clusters[0].version = "1.29.4-do.0".to_owned();
    let fail_res = eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &eol_minor);
    assert_eq!(fail_res.outcome(), Outcome::Failed);
    assert_replayable(&fail_res);

    // Empty/unread /v2/kubernetes/options -> InsufficientEvidence (NEVER false Failed)
    let mut empty_opts = earlier_patch;
    empty_opts.doks_supported_versions.clear();
    let insuff_res = eval(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE, &empty_opts);
    assert_eq!(insuff_res.outcome(), Outcome::InsufficientEvidence);
    assert_replayable(&insuff_res);
}

#[test]
fn f48_log_export_treats_optional_insights_403_gracefully() {
    let now = Utc::now();

    // (a) insights_log_export_error=PermissionDenied with valid Monitoring sink -> Passed + Complete
    let mut with_sink = passing_inputs(now);
    with_sink.insights_log_destinations.clear();
    with_sink.insights_log_policies.clear();
    with_sink.insights_log_export_error = Some(SourceError::PermissionDenied);
    let sink_res = eval(LOG_EXPORT_CONFIGURED, &with_sink);
    assert_eq!(sink_res.outcome(), Outcome::Passed);
    assert_eq!(
        sink_res.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_replayable(&sink_res);

    // Same with NotSupported and App Platform log destination only
    let mut with_app = with_sink.clone();
    with_app.monitoring_sinks.clear();
    with_app.insights_log_export_error = Some(SourceError::NotSupported);
    let app_res = eval(LOG_EXPORT_CONFIGURED, &with_app);
    assert_eq!(app_res.outcome(), Outcome::Passed);
    assert_eq!(
        app_res.collection().coverage.state(),
        CoverageState::Complete
    );

    // (b) insights_log_export_error=PermissionDenied with zero sinks/apps -> InsufficientEvidence
    //     with OutOfLicence (NOT MissingPermission) and honest observation wording
    let mut unprovisioned = with_sink.clone();
    unprovisioned.monitoring_sinks.clear();
    unprovisioned.apps[0].log_destinations.clear();
    let unprov_res = eval(LOG_EXPORT_CONFIGURED, &unprovisioned);
    assert_eq!(unprov_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        unprov_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert!(
        !unprov_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let unprov_obs = unprov_res
        .observations()
        .iter()
        .find(|o| o.key == "log-export-unprovisioned")
        .expect("log-export-unprovisioned observation");
    assert!(unprov_obs.detail.contains("not inspected"));
    assert!(
        !unprov_obs
            .detail
            .contains("Zero Insights log-export policies")
    );
    assert_replayable(&unprov_res);

    // (c) Non-optional Insights error (RateLimited) still degrades coverage with RateLimit
    let mut rate_limited = with_sink;
    rate_limited.insights_log_export_error = Some(SourceError::RateLimited);
    let rl_res = eval(LOG_EXPORT_CONFIGURED, &rate_limited);
    assert_eq!(rl_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        rl_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );
    assert_replayable(&rl_res);
}

#[tokio::test]
async fn f50_f51_f53_client_null_envelopes_429_without_retry_after_and_backup_type_filter() {
    let now = Utc::now();
    let token = AccessToken::parse(TOKEN).unwrap();

    // (a) F-50: Explicit `{ "<key>": null }` on all 9 `required: []` endpoints decodes cleanly,
    //     while required-key `/v2/security/scans/latest` returning `{}` fails closed.
    let fake1 = FakeDigitalocean::start().await;
    fake1.set(
        "/v2/databases",
        vec![Page::ok(json!({ "databases": null }))],
    );
    fake1.set(
        "/v2/kubernetes/options",
        vec![Page::ok(json!({ "options": null }))],
    );
    fake1.set(
        "/v2/monitoring/sinks",
        vec![Page::ok(json!({ "sinks": null }))],
    );
    fake1.set(
        "/v2/microvms/mvm-1/access_tokens",
        vec![Page::ok(json!({ "access_tokens": null }))],
    );
    fake1.set(
        "/v2/security/secrets?per_page=200&page=1",
        vec![Page::ok(json!({ "secrets": null }))],
    );
    fake1.set("/v2/security/scans/latest", vec![Page::ok(json!({}))]);
    let client1 = DigitaloceanClient::new(fake1.origin.clone()).unwrap();
    let inputs1 = client1
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs1.databases_error, None);
    assert!(inputs1.databases.is_empty());
    assert_eq!(inputs1.doks_options_error, None);
    assert!(inputs1.doks_supported_versions.is_empty());
    assert_eq!(inputs1.monitoring_sinks_error, None);
    assert!(inputs1.monitoring_sinks.is_empty());
    assert_eq!(inputs1.microvm_tokens_error, None);
    assert!(inputs1.microvms[0].tokens.is_empty());
    assert_eq!(inputs1.secrets_error, None);
    assert!(inputs1.secrets_metadata.is_empty());
    assert_eq!(inputs1.cspm_scan_error, Some(SourceError::InvalidResponse));

    let fake2 = FakeDigitalocean::start().await;
    fake2.set(
        "/v2/databases/db-prod-1/firewall",
        vec![Page::ok(json!({ "rules": null }))],
    );
    fake2.set(
        "/v2/databases/db-prod-1/logsink",
        vec![Page::ok(json!({ "sinks": null }))],
    );
    fake2.set(
        "/v2/monitoring/sinks/destinations",
        vec![Page::ok(json!({ "destinations": null }))],
    );
    fake2.set(
        "/v2/security/scans/latest?severity=CRITICAL&per_page=200&page=1",
        vec![Page::ok(json!({
            "scan": {
                "id": "scan-100",
                "status": "COMPLETED",
                "findings": [{
                    "rule_uuid": "rule-null-ar",
                    "name": "Null affected resources",
                    "severity": "CRITICAL",
                    "affected_resources_count": 0
                }]
            }
        }))],
    );
    fake2.set(
        "/v2/security/scans/scan-100/findings/rule-null-ar/affected_resources?per_page=200&page=1",
        vec![Page::ok(json!({ "affected_resources": null }))],
    );
    let client2 = DigitaloceanClient::new(fake2.origin.clone()).unwrap();
    let inputs2 = client2
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(inputs2.databases[0].firewall_error, None);
    assert_eq!(inputs2.databases[0].firewall_rules, Some(vec![]));
    assert_eq!(inputs2.databases[0].logsink_error, None);
    assert_eq!(inputs2.databases[0].logsinks, Some(vec![]));
    assert_eq!(inputs2.monitoring_sinks_error, None);
    assert_eq!(inputs2.cspm_findings_error, None);
    assert!(
        inputs2.cspm_critical_high_findings[0]
            .affected_resource_urns
            .is_empty()
    );

    // (b) F-51: HTTP 429 WITHOUT Retry-After or RateLimit-Reset retries with backoff_unit and succeeds.
    let fake_429 = FakeDigitalocean::start().await;
    fake_429.set(
        "/v2/account",
        vec![
            Page::status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "id": "too_many_requests", "message": "Rate limit exceeded." }),
            ),
            Page::ok(json!({
                "account": {
                    "uuid": "user-uuid-1",
                    "email": "ops@northwind.example",
                    "name": "Northwind Ops",
                    "status": "active",
                    "team": { "uuid": "team-northwind-1", "name": "Northwind Cloud Team" }
                }
            })),
        ],
    );
    let client_429 = DigitaloceanClient::new(fake_429.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    let account = client_429
        .verify_account(&token, Instant::now() + std::time::Duration::from_secs(5))
        .await
        .expect("429 without Retry-After must retry with backoff and succeed");
    assert_eq!(account.target_id, "team-northwind-1");
    assert_eq!(fake_429.hits("/v2/account"), 2);

    // Persistent 429 without headers stops cleanly at 1 + MAX_RATE_LIMIT_RETRIES = 4 hits.
    let fake_429_storm = FakeDigitalocean::start().await;
    fake_429_storm.set(
        "/v2/account",
        vec![Page::status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "id": "too_many_requests", "message": "Rate limit exceeded." }),
        )],
    );
    let client_429_storm = DigitaloceanClient::new(fake_429_storm.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(5));
    let storm_err = client_429_storm
        .verify_account(&token, Instant::now() + std::time::Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(storm_err, SourceError::RateLimited);
    assert_eq!(fake_429_storm.hits("/v2/account"), 4);

    // (c) F-53: `/v2/droplets/201/backups` with a recent `"type": "snapshot"` and a stale
    //     `"type": "backup"` selects ONLY the `"backup"` timestamp and fails freshness check.
    let fake_bak = FakeDigitalocean::start().await;
    let recent_snap_ts = now - Duration::hours(1);
    let stale_backup_ts = now - Duration::days(30);
    fake_bak.set(
        "/v2/droplets/201/backups?per_page=200&page=1",
        vec![Page::ok(json!({
            "backups": [
                {
                    "id": 9101,
                    "type": "snapshot",
                    "created_at": recent_snap_ts.to_rfc3339()
                },
                {
                    "id": 9102,
                    "type": "backup",
                    "created_at": stale_backup_ts.to_rfc3339()
                }
            ],
            "meta": { "total": 2 }
        }))],
    );
    let client_bak = DigitaloceanClient::new(fake_bak.origin.clone()).unwrap();
    let bak_inputs = client_bak
        .collect(
            &token,
            "team-northwind-1",
            "Northwind",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    assert_eq!(bak_inputs.droplet_backups_error, None);
    assert_eq!(
        bak_inputs.droplets[0]
            .latest_backup_at
            .map(|ts| ts.timestamp()),
        Some(stale_backup_ts.timestamp())
    );
    let bak_eval = eval(DROPLET_BACKUPS_ENABLED, &bak_inputs);
    assert_eq!(bak_eval.outcome(), Outcome::Failed);
    assert_replayable(&bak_eval);
}

#[test]
fn pre_pr_v1_receipt_replays_identically_offline_while_v2_diverges() {
    // Pinned pre-PR @1 receipt fixture generated directly from commit `70baf547`.
    const PRE_PR_V1_RECEIPT_JSON: &str = include_str!("fixtures/pre_pr_v1_receipt.json");

    let v1_receipt: Receipt = serde_json::from_str(PRE_PR_V1_RECEIPT_JSON)
        .expect("pre-PR @1 DigitalOcean receipt fixture must deserialize");
    assert_eq!(v1_receipt.assessments.len(), 32);
    assert!(
        v1_receipt
            .assessments
            .iter()
            .all(|a| a.rule_version.ends_with("@1")),
        "every assessment in the pre-PR fixture must be @1"
    );

    // 1. Receipt::replay() on the stored @1 receipt reproduces exact @1 versions, outcomes,
    //    coverage, coverage_reasons, counts, and summaries across all 32 rules.
    let replayed = v1_receipt.replay();
    assert_eq!(replayed, v1_receipt);

    // 2. Replayed @1 CheckResults reproduce exact pre-PR @1 versions, outcomes, coverage, and
    //    observations, and export to portable bundles verifiable via RULES + V1_RULES.
    let observed_at = v1_receipt.inputs.observed_at;
    let replayed_checks = v1_receipt.replay_checks("northwind", observed_at, observed_at);
    assert_eq!(replayed_checks.len(), 32);
    let all_replayable: Vec<RuleIdentity> = RULES.iter().chain(V1_RULES.iter()).copied().collect();
    for check in &replayed_checks {
        assert!(check.collection().rule.version.ends_with("@1"));
        let bundle = portable::export("northwind", check).expect("export @1 replayed check");
        let verified = bundle
            .replay(all_replayable.iter().copied())
            .expect("@1 replayed bundle must verify via RULES + V1_RULES");
        assert_eq!(verified.outcome, check.outcome());
    }

    let check_by_id = |id: &str| {
        replayed_checks
            .iter()
            .find(|c| c.collection().rule.id == id)
            .unwrap_or_else(|| panic!("missing replayed check for {id}"))
    };
    assert!(
        check_by_id(LOG_EXPORT_CONFIGURED.id)
            .observations()
            .iter()
            .any(|o| o.key == "insights-log-export-error")
    );
    assert!(
        check_by_id(DATABASE_SUPPORTED_VERSION.id)
            .observations()
            .iter()
            .any(|o| {
                o.key == "db-ver-db-prod-1"
                    && o.detail.contains("in_supported_options=false")
                    && o.detail.contains("FAIL:")
            })
    );
    assert!(
        !check_by_id(DATABASE_BACKUPS_PRESENT.id)
            .observations()
            .iter()
            .any(|o| o.key == "db-bak-db-valkey-1")
    );
    assert!(
        check_by_id(DATABASE_HIGH_AVAILABILITY.id)
            .observations()
            .iter()
            .any(|o| {
                o.key == "db-ha-db-adv-mysql-1"
                    && o.detail
                        .contains("num_nodes=2, standby_connection=present — PASS.")
            })
    );
    assert!(
        check_by_id(DATABASE_LOGSINK_AND_AUDIT_LOGGING.id)
            .observations()
            .iter()
            .any(|o| {
                o.key == "db-logsink-db-prod-1"
                    && o.detail.contains("INSUFFICIENT: zero Logsinks configured")
            })
    );
    assert!(
        check_by_id(DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE.id)
            .observations()
            .iter()
            .any(|o| o.key == "doks-ver-doks-prod-1" && o.detail.contains("supported=false"))
    );
    assert!(
        check_by_id(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL.id)
            .observations()
            .iter()
            .any(|o| o.key == "doks-net-doks-prod-1" && o.detail.contains("invite-only"))
    );
    assert!(
        check_by_id(DOKS_SSO_ENFORCED.id)
            .observations()
            .iter()
            .any(|o| {
                o.key == "doks-sso-doks-prod-1"
                    && o.detail
                        .contains("insufficientEvidence: per-cluster OIDC SSO")
            })
    );
    assert!(
        check_by_id(MONITORING_ALERT_POLICIES_ACTIVE.id)
            .observations()
            .iter()
            .any(|o| o.key == "alert-droplet-201" && o.detail.contains("insights_covered=true"))
    );
    assert!(
        check_by_id(CSPM_NO_CRITICAL_HIGH_FINDINGS.id)
            .observations()
            .iter()
            .any(|o| o.key == "cspm-tier-scope" && o.detail.contains("Spaces public-write"))
    );

    // 3. Evaluating the exact same inputs under active @2 rules diverges on all 11 bumped rules.
    let v2_receipt = Receipt::new(v1_receipt.inputs.clone());
    assert_eq!(v2_receipt.replay(), v2_receipt);
    fn assessment_of<'a>(receipt: &'a Receipt, id: &str) -> &'a RuleAssessment {
        receipt
            .assessments
            .iter()
            .find(|a| a.rule_id == id)
            .unwrap_or_else(|| panic!("missing assessment for {id}"))
    }
    let expected_flips = [
        (
            LOG_EXPORT_CONFIGURED.id,
            RuleOutcome::InsufficientEvidence,
            RuleOutcome::Passed,
        ),
        (
            DATABASE_SUPPORTED_VERSION.id,
            RuleOutcome::Failed,
            RuleOutcome::Passed,
        ),
        (
            DATABASE_BACKUPS_PRESENT.id,
            RuleOutcome::InsufficientEvidence,
            RuleOutcome::Passed,
        ),
        (
            DATABASE_HIGH_AVAILABILITY.id,
            RuleOutcome::Passed,
            RuleOutcome::Failed,
        ),
        (
            DATABASE_LOGSINK_AND_AUDIT_LOGGING.id,
            RuleOutcome::InsufficientEvidence,
            RuleOutcome::Failed,
        ),
        (
            DOKS_SUPPORTED_VERSION_AND_AUTO_UPGRADE.id,
            RuleOutcome::Failed,
            RuleOutcome::Passed,
        ),
        (
            DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL.id,
            RuleOutcome::InsufficientEvidence,
            RuleOutcome::Failed,
        ),
        (
            DOKS_SSO_ENFORCED.id,
            RuleOutcome::InsufficientEvidence,
            RuleOutcome::Failed,
        ),
        (
            DROPLET_BACKUPS_ENABLED.id,
            RuleOutcome::Passed,
            RuleOutcome::Passed,
        ),
        (
            MONITORING_ALERT_POLICIES_ACTIVE.id,
            RuleOutcome::Passed,
            RuleOutcome::Failed,
        ),
        (
            CSPM_NO_CRITICAL_HIGH_FINDINGS.id,
            RuleOutcome::Passed,
            RuleOutcome::Failed,
        ),
    ];
    for (rule_id, v1_outcome, v2_outcome) in expected_flips {
        let a1 = assessment_of(&replayed, rule_id);
        let a2 = assessment_of(&v2_receipt, rule_id);
        assert!(a1.rule_version.ends_with("@1"), "{rule_id} @1 version");
        assert!(a2.rule_version.ends_with("@2"), "{rule_id} @2 version");
        assert_eq!(a1.outcome, v1_outcome, "{rule_id} @1 outcome");
        assert_eq!(a2.outcome, v2_outcome, "{rule_id} @2 outcome");
    }

    // 4. Tampering an outcome or unknown version on a stored @1 receipt fails replay equality.
    let mut tampered_outcome = v1_receipt.clone();
    tampered_outcome
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == DOKS_SSO_ENFORCED.id)
        .unwrap()
        .outcome = RuleOutcome::Passed;
    assert_ne!(tampered_outcome.replay(), tampered_outcome);

    let mut unknown_version = v1_receipt;
    unknown_version
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == DOKS_SSO_ENFORCED.id)
        .unwrap()
        .rule_version = "digitalocean-doks-sso-enforced@99".to_owned();
    assert_ne!(unknown_version.replay(), unknown_version);
}

#[test]
fn unset_parameters_record_setting_not_set_and_failed_checks_omit_it() {
    let now = Utc::now();

    // Unset single parameter records SettingNotSet (not UnconfirmedRoster) and exact blocking key.
    let mut unset_spaces = passing_inputs(now);
    unset_spaces.parameters.max_spaces_key_age_days = None;
    let spaces_res = eval(SPACES_KEYS_ROTATED, &unset_spaces);
    assert_eq!(spaces_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        spaces_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        spaces_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !spaces_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(spaces_res.blocking_settings(), &["Maximum Spaces key age"]);
    assert_replayable(&spaces_res);

    // Multi-parameter CSPM findings rule names only the unset parameter(s).
    let mut unset_finding_age = passing_inputs(now);
    unset_finding_age.parameters.max_finding_age_days = None;
    let one_missing = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &unset_finding_age);
    assert_eq!(one_missing.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        one_missing.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        one_missing.blocking_settings(),
        &["Maximum CSPM finding age"]
    );
    assert_replayable(&one_missing);

    unset_finding_age.parameters.max_scan_age_days = None;
    let both_missing = eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &unset_finding_age);
    assert_eq!(both_missing.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        both_missing.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        both_missing.blocking_settings(),
        &["Maximum CSPM scan age", "Maximum CSPM finding age"]
    );
    assert_replayable(&both_missing);

    // Production scope parameters on Database HA and DOKS HA record SettingNotSet and labels.
    let mut unset_scope = passing_inputs(now);
    unset_scope.parameters.production_database_cluster_ids = None;
    unset_scope.parameters.production_project_ids = None;
    unset_scope.parameters.production_tags = None;
    unset_scope.parameters.production_doks_cluster_ids = None;
    let db_ha_res = eval(DATABASE_HIGH_AVAILABILITY, &unset_scope);
    assert_eq!(db_ha_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        db_ha_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        db_ha_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        db_ha_res.blocking_settings(),
        &[
            "Production database cluster IDs",
            "Production project IDs",
            "Production tags"
        ]
    );
    assert_replayable(&db_ha_res);

    let doks_ha_res = eval(DOKS_HA_AND_SURGE_UPGRADE, &unset_scope);
    assert_eq!(doks_ha_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        doks_ha_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        doks_ha_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        doks_ha_res.blocking_settings(),
        &["Production DOKS cluster IDs", "Production tags"]
    );
    assert_replayable(&doks_ha_res);

    // ssh-rsa key with unset minRsaKeyBits records SettingNotSet and blocks on Minimum RSA key size.
    let mut unset_rsa = passing_inputs(now);
    unset_rsa.parameters.min_rsa_key_bits = None;
    let rsa_res = eval(SSH_KEYS_STRONG_ALGORITHMS, &unset_rsa);
    assert_eq!(rsa_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        rsa_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(rsa_res.blocking_settings(), &["Minimum RSA key size"]);
    assert_replayable(&rsa_res);

    // Failed check alongside an unset parameter (ssh-rsa with unset minRsaKeyBits + failing
    // ssh-dss key) settles to Failed with Complete coverage, no SettingNotSet, and no blocking
    // settings.
    let mut failed_with_unset = unset_rsa;
    failed_with_unset.ssh_keys.push(SshKey {
        id: 204,
        name: "legacy-dsa".to_owned(),
        fingerprint: "aa:bb:cc:dd:ee:24".to_owned(),
        public_key: dsa_ssh_public_key(),
    });
    let failed_res = eval(SSH_KEYS_STRONG_ALGORITHMS, &failed_with_unset);
    assert_eq!(failed_res.outcome(), Outcome::Failed);
    assert_eq!(
        failed_res.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(failed_res.collection().coverage.reasons().is_empty());
    assert!(failed_res.blocking_settings().is_empty());
    assert_replayable(&failed_res);

    // Real API gaps are preserved on Failed checks even when SettingNotSet is stripped.
    let mut failed_with_gap = failed_with_unset;
    failed_with_gap.ssh_keys_error = Some(SourceError::PaginationGap);
    let gap_res = eval(SSH_KEYS_STRONG_ALGORITHMS, &failed_with_gap);
    assert_eq!(gap_res.outcome(), Outcome::Failed);
    assert_eq!(
        gap_res.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        gap_res.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert!(gap_res.blocking_settings().is_empty());
    assert_replayable(&gap_res);
}
