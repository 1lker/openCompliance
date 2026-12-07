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
    client::{AccessToken, DigitaloceanClient},
    rules::*,
    test_support::{
        CANARY_APP_ENV_VALUE, CANARY_DB_PASSWORD, FakeDigitalocean, Page, TOKEN,
        dsa_ssh_public_key, full_parameters, passing_inputs, rsa_ssh_public_key, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome, Provider, RuleIdentity, portable,
    },
    server_secret::EncryptionSecret,
};

fn eval(rule: RuleIdentity, inputs: &Inputs) -> crate::connector_contract::CheckResult {
    let finished = inputs.observed_at;
    let started = finished - Duration::seconds(2);
    evaluate_one(rule, inputs, started, finished)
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
    for (rule, cat) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(cat.rule, *rule);
        assert_eq!(rule.provider, Provider::Digitalocean);
        assert!(rule.record_addressed);
        assert_eq!(rule.version, format!("{}@1", rule.id));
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
        assert_eq!(cat.versions.len(), 1);
        assert_eq!(cat.versions[0].version, rule.version);
    }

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

    let results = evaluate_all(&inputs, now - Duration::seconds(5), now);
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

    // InsufficientEvidence (OutOfLicence): zero Logsinks configured (paid external SIEM) — NEVER Fail!
    let mut no_sink = passing_inputs(now);
    no_sink.databases[0].logsinks = Some(vec![]);
    let res = eval(DATABASE_LOGSINK_AND_AUDIT_LOGGING, &no_sink);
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

    // InsufficientEvidence (OutOfLicence): invite-only Control Plane Firewall absent — NEVER Fail!
    let mut no_cpf = passing_inputs(now);
    no_cpf.doks_clusters[0].control_plane_firewall = None;
    let res = eval(DOKS_NETWORK_ISOLATION_AND_CONTROL_PLANE_FIREWALL, &no_cpf);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert_replayable(&res);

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

    // InsufficientEvidence (OutOfLicence): SSO not enabled (no external OIDC IdP)
    let mut disabled = passing_inputs(now);
    disabled.doks_clusters[0].sso = None;
    let res = eval(DOKS_SSO_ENFORCED, &disabled);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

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

    // Free plan (no Basic workloads) with zero findings still passes and records Free Standard scope
    let mut free_tier = passing_inputs(now);
    free_tier.cspm_settings = Some(CspmSettings {
        has_basic_tier_coverage: false,
        basic_covered_workloads: 0,
        suppressions_count: 0,
    });
    assert_eq!(
        eval(CSPM_NO_CRITICAL_HIGH_FINDINGS, &free_tier).outcome(),
        Outcome::Passed
    );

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
    let cfg = Config::fixture("northwind", fake.origin.clone(), None);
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
            "fallback",
            "Fallback",
            full_parameters(),
            Instant::now() + std::time::Duration::from_secs(30),
        )
        .await;
    let finished = Utc::now().max(inputs.observed_at);

    // Confirm GET /v2/security/secrets/{secret} was NEVER requested
    assert_eq!(fake.hits("/v2/security/secrets/stripe-api-key"), 0);
    assert_eq!(fake.hits("/v2/security/secrets?per_page=200&page=1"), 1);

    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.replay(), receipt);
    let results = evaluate_all(&inputs, started, finished);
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
    let client = DigitaloceanClient::new(fake.origin.clone()).unwrap();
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

    // Token-based multi-page Insights destinations
    fake.set(
        "/v2/insights/log-export/destinations?pagination.per_page=200&pagination.page=1",
        vec![Page::ok(json!({
            "destinations": [{
                "uuid": "dest-1",
                "name": "Dest 1",
                "endpoint": "https://logs1.northwind.example/otlp",
                "enabled": true,
                "status": "ACTIVE"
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
                "status": "ACTIVE"
            }],
            "pagination": {}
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
    assert_eq!(inputs.insights_log_destinations.len(), 2);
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

    // 401 on revoked token -> Authentication (never MissingScope/PermissionDenied)
    fake.revoke();
    assert_eq!(
        client.verify_account(&token).await,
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
    assert_eq!(
        revoked_inputs.health().state,
        crate::connector_contract::health::HealthState::Revoked
    );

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

    // Missing encryption secret refused
    assert!(Config::load_with(&private_policy, true, &ws_only, || Ok(None)).is_err());

    // Demo workspace name refused
    let demo_ws = |key: &str| (key == WORKSPACE_SETTING).then(|| "demo".to_owned());
    assert!(Config::load_with(&private_policy, true, &demo_ws, make_secret).is_err());

    // Valid without token file
    let cfg = Config::load_with(&private_policy, true, &ws_only, make_secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), "northwind");
    assert!(!cfg.has_token_file());
    assert!(!cfg.secret_reference_label().is_empty());

    // Valid with token file
    let (_dir, path) = token_file();
    let path_str = path.to_str().unwrap().to_owned();
    let with_file = |key: &str| match key {
        WORKSPACE_SETTING => Some("northwind".to_owned()),
        TOKEN_FILE_SETTING => Some(path_str.clone()),
        _ => None,
    };
    let cfg_file = Config::load_with(&private_policy, true, &with_file, make_secret)
        .unwrap()
        .unwrap();
    assert!(cfg_file.has_token_file());
    assert_eq!(cfg_file.secret_reference_label(), path_str);
}
