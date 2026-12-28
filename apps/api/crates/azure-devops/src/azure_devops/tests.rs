//! Comprehensive unit, fixture, mock-HTTP, offline-replay, 64 KiB portable-export, and
//! secret-redaction tests for all 12 Azure DevOps Services rules (IAN-216, IAN-503).

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    os::unix::fs::symlink,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::{
    Config, ENV_CLIENT_CERTIFICATE_FILE, ENV_CLIENT_ID, ENV_CLIENT_SECRET_FILE,
    ENV_DELEGATED_TOKEN_FILE, ENV_MANAGED_IDENTITY, ENV_PAT_FILE, ENV_WORKSPACE, Failure,
    TokenSeal,
    auth::{
        AuthError, AuthHeader, AuthKind, Credentials, SecretMaterial, client_assertion,
        entra_token_endpoint, thumbprint, valid_ado_approver_id, valid_email, valid_guid,
        valid_tenant_id,
    },
    client::{
        AdvSecAlert, AuditLogSample, AuditStream, CompletionOptions, IdentityRef, PullRequest,
        ReviewerVote, SourceError, parse_base_url, valid_organization,
    },
    constants::{DEFAULT_TOP_PAGE_SIZE, VOTE_APPROVED},
    pr_needs_labels,
    routes::{ConnectRequest, RetrospectiveApprovalRequest, ScheduleRequest},
    rules::{
        self, AdvSecReadStatus, AlertGroupSummary, JUDGES, JudgedAdvSecVulns, JudgedAuditing,
        JudgedProjectVisibility, JudgedRepoCoverage, RULES, RepoCoverageDetails,
        auditing_streams::{
            self, AuditStreamsReadStatus, AuditingProbeStatus, JudgedAuditingStreams,
        },
        normalize_ref_name,
        pr_approval::{self, ObservedPullRequest, PrVerdict, RetrospectiveApproval},
    },
    store::{
        NotCoveredReason, RepositoryDecision, StoredRepository, not_covered_repositories,
        repo_coverage_judged,
    },
    test_support::{FakeAdo, MISSING_BRANCH, ScriptedResponse, TEST_CLIENT_ID, TEST_TENANT_ID},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Outcome, Target,
        health::{HealthChange, HealthState},
        portable::{self},
    },
    secret_file::MAX_CREDENTIAL_FILE_BYTES,
    server_secret::EncryptionSecret,
    test_settings::{Settings, State, TestParameterValue as ParamValue},
};

const WORKSPACE: &str = "ws-northwind";
const ORG: &str = "northwind";
const REPO_ID: &str = "repo-payments-1";
const REPO_NAME: &str = "Core/payments-api";
const PROD_BRANCH: &str = "refs/heads/main";
const ALICE_GUID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_GUID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const CAROL_GUID: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap()
}

fn test_deadline() -> Instant {
    Instant::now() + StdDuration::from_secs(30)
}

fn identity(id: &str, email: &str) -> IdentityRef {
    IdentityRef {
        id: id.to_owned(),
        unique_name: Some(email.to_owned()),
        display_name: Some(id.to_owned()),
    }
}

fn base_pr(
    pr_id: i64,
    creator_id: &str,
    creator_email: &str,
    closed_at: DateTime<Utc>,
    reviewers: Vec<ReviewerVote>,
) -> PullRequest {
    PullRequest {
        pull_request_id: pr_id,
        title: Some(format!("PR #{pr_id}")),
        status: Some("completed".to_owned()),
        created_by: Some(identity(creator_id, creator_email)),
        closed_by: Some(identity(creator_id, creator_email)),
        closed_date: Some(closed_at),
        target_ref_name: Some(PROD_BRANCH.to_owned()),
        last_merge_source_commit: Some("src111".to_owned()),
        last_merge_commit: Some("mrg222".to_owned()),
        reviewers: Some(reviewers),
        completion_options: Some(CompletionOptions {
            bypass_policy: Some(false),
            bypass_reason: None,
        }),
    }
}

fn pr_settings(label: Option<&str>, retro_days: Option<u16>) -> Settings {
    let mut s = Settings::defaults(pr_approval::PARAMETERS.parameters);
    if let Some(l) = label {
        s = s.with(
            pr_approval::PARAM_EMERGENCY_LABEL.key,
            ParamValue::Label {
                label: l.to_owned(),
            },
        );
    }
    if let Some(d) = retro_days {
        s = s.with(
            pr_approval::PARAM_RETRO_DAYS.key,
            ParamValue::Days { days: d },
        );
    }
    s
}

fn assert_portable_replay(result: &CheckResult, expected: Outcome) {
    assert_eq!(result.outcome(), expected);
    assert!(
        portable::fits(WORKSPACE, result),
        "exported check must fit 64 KiB portable limit"
    );
    let bundle = portable::export(WORKSPACE, result).expect("bundle exports");
    let bytes = serde_json::to_vec(&bundle).expect("bundle serializes");
    assert!(bytes.len() <= 64 * 1024, "export was {} bytes", bytes.len());
    let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
    let verified = portable::verify_judged(&bytes[..], &digest, RULES, &JUDGES)
        .expect("bundle verifies and replays offline");
    assert_eq!(verified.outcome, expected);
}

fn generate_test_rsa_cert_and_pubkey() -> (String, String) {
    static CACHED: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("key.pem");
            let cert_path = dir.path().join("cert.pem");
            let status = Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    key_path.to_str().unwrap(),
                    "-out",
                    cert_path.to_str().unwrap(),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=ado-unit-test",
                ])
                .output()
                .expect("openssl req must be available");
            assert!(
                status.status.success(),
                "openssl req failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
            let pubkey_out = Command::new("openssl")
                .args([
                    "x509",
                    "-in",
                    cert_path.to_str().unwrap(),
                    "-pubkey",
                    "-noout",
                ])
                .output()
                .expect("openssl x509 pubkey failed");
            assert!(pubkey_out.status.success());

            let combined = format!(
                "{}\n{}",
                fs::read_to_string(&key_path).unwrap(),
                fs::read_to_string(&cert_path).unwrap()
            );
            let pubkey = String::from_utf8(pubkey_out.stdout).unwrap();
            (combined, pubkey)
        })
        .clone()
}

// =============================================================================
// 1. Catalog / Contract Alignment, Scope Safety & Operator Config Loading
// =============================================================================

#[test]
fn config_load_validates_credential_sources_secret_files_and_secretless_managed_identity() {
    let private_policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let mut example_policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    example_policy.approval_example = true;

    let lookup_from = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };
    let with_enc = || Ok(Some(EncryptionSecret::from_bytes(&[9u8; 32])));
    let without_enc = || Ok(None);

    // Unconfigured -> Ok(None)
    assert!(
        Config::load_with(&private_policy, true, &lookup_from(&[]), without_enc)
            .unwrap()
            .is_none()
    );

    let dir = tempfile::tempdir().unwrap();
    let pat_file = dir.path().join("ado-pat.txt");
    fs::write(&pat_file, "synthetic-pat-value\n").unwrap();

    // Public demo, approval example, or missing shared OIDC -> refused
    let valid_pat_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_PAT_FILE, pat_file.to_str().unwrap()),
    ];
    assert!(Config::load_with(&demo_policy, true, &lookup_from(&valid_pat_env), with_enc).is_err());
    assert!(
        Config::load_with(
            &example_policy,
            true,
            &lookup_from(&valid_pat_env),
            with_enc
        )
        .is_err()
    );
    assert!(
        Config::load_with(
            &private_policy,
            false,
            &lookup_from(&valid_pat_env),
            with_enc
        )
        .is_err()
    );

    // Invalid workspace ("demo" or missing) -> refused
    let demo_ws = [
        (ENV_WORKSPACE, "demo"),
        (ENV_PAT_FILE, pat_file.to_str().unwrap()),
    ];
    assert!(Config::load_with(&private_policy, true, &lookup_from(&demo_ws), with_enc).is_err());

    // Zero or multiple credential sources -> refused, naming the settings to choose from or the
    // ones that are set together
    let none = Config::load_with(
        &private_policy,
        true,
        &lookup_from(&[(ENV_WORKSPACE, WORKSPACE)]),
        with_enc,
    )
    .unwrap_err()
    .to_string();
    for setting in [
        ENV_MANAGED_IDENTITY,
        ENV_CLIENT_SECRET_FILE,
        ENV_CLIENT_CERTIFICATE_FILE,
        ENV_PAT_FILE,
        ENV_DELEGATED_TOKEN_FILE,
    ] {
        assert!(none.contains(setting), "{none}");
    }
    let dual_source = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_PAT_FILE, pat_file.to_str().unwrap()),
        (ENV_MANAGED_IDENTITY, "true"),
    ];
    let dual = Config::load_with(&private_policy, true, &lookup_from(&dual_source), with_enc)
        .unwrap_err()
        .to_string();
    assert!(
        dual.contains(ENV_MANAGED_IDENTITY) && dual.contains(ENV_PAT_FILE),
        "{dual}"
    );
    assert!(!dual.contains(pat_file.to_str().unwrap()), "{dual}");

    // Missing, directory, symlink, empty, and oversized secret files -> refused
    let missing = dir.path().join("does-not-exist.txt");
    let link = dir.path().join("link.txt");
    symlink(&pat_file, &link).unwrap();
    let empty_file = dir.path().join("empty.txt");
    fs::write(&empty_file, "   \n").unwrap();
    let big_file = dir.path().join("oversized.txt");
    fs::write(
        &big_file,
        vec![b'a'; MAX_CREDENTIAL_FILE_BYTES as usize + 1],
    )
    .unwrap();
    for bad_path in [&missing, dir.path(), &link, &empty_file, &big_file] {
        let env = [
            (ENV_WORKSPACE, WORKSPACE),
            (ENV_PAT_FILE, bad_path.to_str().unwrap()),
        ];
        assert!(
            Config::load_with(&private_policy, true, &lookup_from(&env), with_enc).is_err(),
            "bad path {:?} must be refused",
            bad_path
        );
    }

    // Invalid certificate PEM -> refused at startup
    let bad_cert = dir.path().join("bad-cert.pem");
    fs::write(&bad_cert, "not a pem certificate").unwrap();
    let bad_cert_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_CLIENT_CERTIFICATE_FILE, bad_cert.to_str().unwrap()),
    ];
    assert!(
        Config::load_with(&private_policy, true, &lookup_from(&bad_cert_env), with_enc).is_err()
    );

    // File-based auth requires OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE
    assert!(
        Config::load_with(
            &private_policy,
            true,
            &lookup_from(&valid_pat_env),
            without_enc
        )
        .is_err()
    );
    let pat_cfg = Config::load_with(
        &private_policy,
        true,
        &lookup_from(&valid_pat_env),
        with_enc,
    )
    .unwrap()
    .expect("valid PAT config loads");
    assert_eq!(pat_cfg.workspace(), WORKSPACE);
    assert_eq!(pat_cfg.auth_kind(), AuthKind::Pat);
    assert_eq!(pat_cfg.secret_file(), Some(pat_file.as_path()));
    assert!(pat_cfg.seal().is_some());

    // CLIENT_ID without managed identity or non-GUID CLIENT_ID -> refused
    let bad_cid = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_PAT_FILE, pat_file.to_str().unwrap()),
        (ENV_CLIENT_ID, TEST_CLIENT_ID),
    ];
    assert!(Config::load_with(&private_policy, true, &lookup_from(&bad_cid), with_enc).is_err());
    let bad_mi_cid = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_MANAGED_IDENTITY, "true"),
        (ENV_CLIENT_ID, "not-a-guid"),
    ];
    assert!(
        Config::load_with(
            &private_policy,
            true,
            &lookup_from(&bad_mi_cid),
            without_enc
        )
        .is_err()
    );

    // Secretless managed identity works WITHOUT OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE!
    let mi_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_MANAGED_IDENTITY, "true"),
        (ENV_CLIENT_ID, TEST_CLIENT_ID),
    ];
    let mi_cfg = Config::load_with(&private_policy, true, &lookup_from(&mi_env), without_enc)
        .unwrap()
        .expect("secretless managed identity loads without encryption secret");
    assert_eq!(mi_cfg.auth_kind(), AuthKind::EntraManagedIdentity);
    assert!(mi_cfg.secret_file().is_none());
    assert!(mi_cfg.seal().is_none());
    assert_eq!(mi_cfg.managed_identity_client_id(), Some(TEST_CLIENT_ID));

    // 325-62: OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY=false (or 0) alone is disabled
    // rather than crashing startup (even without workspace or OIDC).
    for disabled_val in ["false", "FALSE", "0", " false "] {
        let env = [(ENV_MANAGED_IDENTITY, disabled_val)];
        assert!(
            Config::load_with(&private_policy, false, &lookup_from(&env), without_enc)
                .unwrap()
                .is_none(),
            "MANAGED_IDENTITY={disabled_val:?} alone must disable connector cleanly"
        );
    }
    let bad_mi_val = [(ENV_MANAGED_IDENTITY, "maybe")];
    assert!(
        Config::load_with(
            &private_policy,
            true,
            &lookup_from(&bad_mi_val),
            without_enc
        )
        .is_err()
    );

    // 325-63: Test Config::load_with on client-secret, delegated-token, and client-certificate files!
    let client_secret_file = dir.path().join("client-secret.txt");
    fs::write(&client_secret_file, "entra-sp-client-secret-value\n").unwrap();
    let cs_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_CLIENT_SECRET_FILE, client_secret_file.to_str().unwrap()),
    ];
    let cs_cfg = Config::load_with(&private_policy, true, &lookup_from(&cs_env), with_enc)
        .unwrap()
        .expect("client-secret config loads");
    assert_eq!(cs_cfg.auth_kind(), AuthKind::EntraClientSecret);
    assert_eq!(cs_cfg.secret_file(), Some(client_secret_file.as_path()));
    assert!(cs_cfg.seal().is_some());

    let delegated_file = dir.path().join("delegated-token.txt");
    fs::write(&delegated_file, "eyJhbGciOiJSUzI1NiJ9.payload.sig\n").unwrap();
    let del_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_DELEGATED_TOKEN_FILE, delegated_file.to_str().unwrap()),
    ];
    let del_cfg = Config::load_with(&private_policy, true, &lookup_from(&del_env), with_enc)
        .unwrap()
        .expect("delegated-token config loads");
    assert_eq!(del_cfg.auth_kind(), AuthKind::DelegatedToken);
    assert_eq!(del_cfg.secret_file(), Some(delegated_file.as_path()));
    assert!(del_cfg.seal().is_some());

    let (combined_pem, _) = generate_test_rsa_cert_and_pubkey();
    let cert_file = dir.path().join("client-cert.pem");
    fs::write(&cert_file, &combined_pem).unwrap();
    let cert_env = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_CLIENT_CERTIFICATE_FILE, cert_file.to_str().unwrap()),
    ];
    let cert_cfg = Config::load_with(&private_policy, true, &lookup_from(&cert_env), with_enc)
        .unwrap()
        .expect("multi-line PEM certificate config loads");
    assert_eq!(cert_cfg.auth_kind(), AuthKind::EntraClientCertificate);
    assert_eq!(cert_cfg.secret_file(), Some(cert_file.as_path()));
    assert!(cert_cfg.seal().is_some());

    // 325-62: Single-line secrets containing embedded control chars (`\n`, `\r`, `\t`) fail at
    // startup (Config::load_with) and SecretMaterial::parse!
    for (name, bad_contents) in [
        ("newline-pat", "line-one\nline-two\n"),
        ("cr-pat", "line-one\rline-two"),
        ("tab-secret", "part1\tpart2"),
    ] {
        assert!(
            SecretMaterial::parse(bad_contents).is_none(),
            "SecretMaterial::parse must reject {name}"
        );
        let bad_file = dir.path().join(format!("{name}.txt"));
        fs::write(&bad_file, bad_contents).unwrap();
        for env_key in [
            ENV_PAT_FILE,
            ENV_CLIENT_SECRET_FILE,
            ENV_DELEGATED_TOKEN_FILE,
        ] {
            let env = [
                (ENV_WORKSPACE, WORKSPACE),
                (env_key, bad_file.to_str().unwrap()),
            ];
            assert!(
                Config::load_with(&private_policy, true, &lookup_from(&env), with_enc).is_err(),
                "{env_key} must refuse {name} with control chars at startup"
            );
        }
    }
}

// =============================================================================
// 2. First Check: ado-merged-pr-approved (Acceptance, 325-3, 325-28, Replay)
// =============================================================================

// =============================================================================
// 3. Remaining 10 Critical Rules (Pass, Fail, InsufficientEvidence, 325-22/26/28)
// =============================================================================

#[test]
fn ado_auditing_on_never_fails_on_empty_log_and_replays_offline() {
    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };

    let pass = rules::auditing_check(
        target.clone(),
        &JudgedAuditing {
            audit_log_read: true,
            entry_count: 3,
            has_more: true,
            read_permission: Some(true),
            auditing_policy_confirmed: None,
            api_note: None,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass, Outcome::Passed);

    let empty = rules::auditing_check(
        target.clone(),
        &JudgedAuditing {
            audit_log_read: true,
            entry_count: 0,
            has_more: false,
            read_permission: Some(true),
            auditing_policy_confirmed: None,
            api_note: None,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&empty, Outcome::InsufficientEvidence);

    let confirmed_off = rules::auditing_check(
        target,
        &JudgedAuditing {
            audit_log_read: true,
            entry_count: 0,
            has_more: false,
            read_permission: Some(true),
            auditing_policy_confirmed: Some("off".to_owned()),
            api_note: None,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&confirmed_off, Outcome::Failed);
}

#[test]
fn ado_public_projects_and_in_scope_repositories_covered_pass_fail_insufficient_with_replay() {
    let now = fixed_time();
    let proj_target = Target {
        id: "proj-1".to_owned(),
        name: "Core".to_owned(),
    };
    let unset_pub = Settings::defaults(rules::PUBLIC_PROJECTS_PARAMS.parameters);
    let confirmed_none_pub = Settings::new(vec![crate::test_settings::Setting {
        key: rules::PARAM_APPROVED_PUBLIC_PROJECTS.key.to_owned(),
        label: rules::PARAM_APPROVED_PUBLIC_PROJECTS.label.to_owned(),
        state: State::None,
    }]);

    let priv_ok = rules::public_project_check(
        proj_target.clone(),
        &JudgedProjectVisibility {
            project_id: "proj-1".to_owned(),
            project_name: "Core".to_owned(),
            visibility: Some("private".to_owned()),
        },
        &unset_pub,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&priv_ok, Outcome::Passed);

    let pub_fail = rules::public_project_check(
        proj_target.clone(),
        &JudgedProjectVisibility {
            project_id: "proj-1".to_owned(),
            project_name: "Core".to_owned(),
            visibility: Some("public".to_owned()),
        },
        &confirmed_none_pub,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pub_fail, Outcome::Failed);
    assert_eq!(pub_fail.failing_resources()[0].id, "project/proj-1");
    assert!(priv_ok.failing_resources().is_empty());

    let pub_unset = rules::public_project_check(
        proj_target,
        &JudgedProjectVisibility {
            project_id: "proj-1".to_owned(),
            project_name: "Core".to_owned(),
            visibility: Some("public".to_owned()),
        },
        &unset_pub,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pub_unset, Outcome::InsufficientEvidence);

    let mk_repo =
        |id: &str, name: &str, decision: Option<&str>, accessible: bool, branch: Option<&str>| {
            StoredRepository {
                repository_id: id.to_owned(),
                project_id: "proj-1".to_owned(),
                project_name: "Core".to_owned(),
                name: name.to_owned(),
                default_branch: Some(PROD_BRANCH.to_owned()),
                production_branch: branch.map(str::to_owned),
                is_disabled: Some(false),
                is_fork: Some(false),
                is_in_maintenance: Some(false),
                web_url: None,
                accessible,
                decision: decision.map(str::to_owned),
                decided_name: Some(format!("Core/{name}")),
                out_of_scope_reason: None,
                decided_at: Some(now),
                last_seen_at: now,
            }
        };
    let org_target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };

    let repos_ok = vec![
        mk_repo(
            "r1",
            "payments",
            Some(RepositoryDecision::Selected.as_str()),
            true,
            Some(PROD_BRANCH),
        ),
        mk_repo(
            "r2",
            "sandbox",
            Some(RepositoryDecision::OutOfScope.as_str()),
            true,
            None,
        ),
    ];
    assert!(not_covered_repositories(&repos_ok).is_empty());
    let (judged_ok, details_ok) = repo_coverage_judged(&repos_ok, true);
    let cov_pass = rules::repos_covered_check(
        WORKSPACE,
        org_target.clone(),
        &judged_ok,
        &details_ok,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&cov_pass, Outcome::Passed);

    let mut renamed = mk_repo(
        "r1",
        "payments-v2",
        Some("selected"),
        true,
        Some(PROD_BRANCH),
    );
    renamed.decided_name = Some("Core/payments".to_owned());
    let undecided = mk_repo("r3", "new-service", None, true, None);
    let nc = not_covered_repositories(&[renamed.clone(), undecided.clone()]);
    assert!(
        nc.iter()
            .any(|r| r.reasons.contains(&NotCoveredReason::Renamed))
    );
    assert!(
        nc.iter()
            .any(|r| r.reasons.contains(&NotCoveredReason::Undecided))
    );
    let (judged_fail, details_fail) = repo_coverage_judged(
        &[renamed, undecided, mk_repo("r4", "other", None, true, None)],
        true,
    );
    let cov_fail = rules::repos_covered_check(
        WORKSPACE,
        org_target.clone(),
        &judged_fail,
        &details_fail,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&cov_fail, Outcome::Failed);
    assert_eq!(
        cov_fail
            .failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["repository/r3", "repository/r4"]
    );
    let mut incomplete = judged_fail.clone();
    incomplete.no_production_branch_count = 1;
    let mixed = rules::repos_covered_check(
        WORKSPACE,
        org_target.clone(),
        &incomplete,
        &details_fail,
        Coverage::complete(),
        now,
        now,
    );
    assert_eq!(mixed.outcome(), Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());

    let cov_insuff = rules::repos_covered_check(
        WORKSPACE,
        org_target,
        &JudgedRepoCoverage {
            listing_complete: false,
            total_listed: 0,
            selected_count: 1,
            out_of_scope_count: 0,
            missing_selected_count: 0,
            undecided_count: 0,
            disabled_selected_count: 0,
            in_maintenance_selected_count: 0,
            no_production_branch_count: 0,
        },
        &RepoCoverageDetails::default(),
        Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        now,
        now,
    );
    assert_portable_replay(&cov_insuff, Outcome::InsufficientEvidence);

    // An open alert without a severity may be critical or high, so it is never skipped.
    for (alerts, expected) in [
        (json!([]), Outcome::Passed),
        (
            json!([{ "alertId": 1, "severity": "low" }]),
            Outcome::Passed,
        ),
        (json!([{ "alertId": 1 }]), Outcome::InsufficientEvidence),
    ] {
        let alerts = AdvSecAlert::from_json(alerts);
        let (critical, high, unstated_severity_count) = JudgedAdvSecVulns::sort_alerts(alerts);
        let result = rules::advsec_vulns_check(
            WORKSPACE,
            Target {
                id: REPO_ID.to_owned(),
                name: REPO_NAME.to_owned(),
            },
            &JudgedAdvSecVulns {
                read_status: AdvSecReadStatus::Read,
                code_security_enabled: Some(true),
                listing_complete: true,
                critical: AlertGroupSummary::from_alerts(&critical),
                high: AlertGroupSummary::from_alerts(&high),
                unstated_severity_count,
            },
            &critical,
            &high,
            &Settings::defaults(rules::ADVSEC_VULNS_PARAMS.parameters),
            Coverage::complete(),
            now,
            now,
        );
        assert_portable_replay(&result, expected);
    }
}

// =============================================================================
// 4. Large-Population 64 KiB Portable Export & Offline Replay Guarantee (325-14)
// =============================================================================

// =============================================================================
// 5. Mock HTTP Server Tests: Real Cert PS256 JWT, PAT, Nullable Arrays,
//    100-item Projects Page, PCA aadsp. & Error Propagation, Transport Hardening
// =============================================================================

// =============================================================================
// 6. Endpoint Validation, Ref Normalization, Health, DTO Hardening & Scrubbing
// =============================================================================

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn endpoint_validation_normalization_health_dto_denial_and_secret_scrubbing() {
    // Organization validation per Microsoft Learn VS850015 (1..=49, ASCII alnum + hyphen,
    // starts/ends alnum) (325-4)
    assert!(valid_organization("northwind-corp-01"));
    assert!(valid_organization("a"));
    assert!(valid_organization(&"a".repeat(49)));
    assert!(!valid_organization(&"a".repeat(50)));
    assert!(!valid_organization(""));
    assert!(!valid_organization("-leading"));
    assert!(!valid_organization("trailing-"));
    assert!(!valid_organization("has_underscore"));
    assert!(!valid_organization("has.dot"));
    assert!(!valid_organization(".."));
    assert!(!valid_organization("org/inject"));

    // Tenant ID & GUID validation + Entra token endpoint URL construction (325-4)
    assert!(valid_guid(TEST_TENANT_ID));
    assert!(!valid_guid("not-a-guid"));
    assert!(valid_tenant_id(TEST_TENANT_ID));
    assert!(valid_tenant_id("contoso.onmicrosoft.com"));
    assert!(!valid_tenant_id("singlelabel"));
    assert!(!valid_tenant_id("contoso.com/evil"));
    assert!(!valid_tenant_id("contoso.com?x=1"));
    assert!(!valid_tenant_id("contoso.com#frag"));
    assert!(!valid_tenant_id("../evil.com"));
    assert!(entra_token_endpoint("contoso.onmicrosoft.com").is_some());
    assert!(entra_token_endpoint("bad/tenant").is_none());

    // parse_base_url rejects query, userinfo, fragment, and non-loopback http
    assert!(parse_base_url("https://dev.azure.com", false).is_some());
    assert!(parse_base_url("https://dev.azure.com?inject=1", false).is_none());
    assert!(parse_base_url("https://user:pass@dev.azure.com", false).is_none());
    assert!(parse_base_url("http://127.0.0.1:8080", false).is_none());
    assert!(parse_base_url("http://127.0.0.1:8080", true).is_some());
    assert!(parse_base_url("http://evil.example.com", true).is_none());

    // normalize_ref_name bounds & bare prefix rejection (325-44)
    assert_eq!(
        normalize_ref_name("main").as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(
        normalize_ref_name("refs/heads/release/v1").as_deref(),
        Some("refs/heads/release/v1")
    );
    assert!(normalize_ref_name("").is_none());
    assert!(normalize_ref_name("refs/").is_none());
    assert!(normalize_ref_name("refs/heads/").is_none());
    assert!(normalize_ref_name("refs/heads").is_none());
    assert!(normalize_ref_name("refs/heads/main/").is_none());
    assert!(normalize_ref_name("refs//heads/main").is_none());
    assert!(normalize_ref_name("a..b").is_none());
    assert!(normalize_ref_name("main branch").is_none());
    assert!(normalize_ref_name(&"a".repeat(250)).is_none());

    // run_health emits Revoked { reason: None } for refused/unreadable credentials (325-18)
    assert_eq!(
        rules::run_health(Some(Failure::CredentialRefused), false, &[]),
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );
    assert_eq!(
        rules::run_health(Some(Failure::CredentialUnreadable), false, &[]),
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );

    // ConnectRequest refuses raw `secret` and `authKind` (325-1)
    assert!(
        serde_json::from_value::<ConnectRequest>(json!({
            "organization": ORG,
            "secret": "should-never-be-accepted"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ConnectRequest>(json!({
            "organization": ORG,
            "authKind": "entra_managed_identity"
        }))
        .is_err()
    );

    // RetrospectiveApprovalRequest requires approverAdoId and refuses client-supplied `approvedAt` (325-3, 325-48)
    assert!(
        serde_json::from_value::<RetrospectiveApprovalRequest>(json!({
            "repositoryId": REPO_ID,
            "pullRequestId": 1,
            "approverAdoId": CAROL_GUID,
            "approvedAt": "2020-01-01T00:00:00Z",
            "reason": "Backdate attempt"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<RetrospectiveApprovalRequest>(json!({
            "repositoryId": REPO_ID,
            "pullRequestId": 1,
            "reason": "Omitted approverAdoId"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<RetrospectiveApprovalRequest>(json!({
            "repositoryId": REPO_ID,
            "pullRequestId": 1,
            "approverAdoId": null,
            "reason": "Null approverAdoId"
        }))
        .is_err()
    );
    assert!(valid_email("carol@northwind.example"));
    assert!(!valid_email("a@b"));
    assert!(!valid_email("not-an-email"));
    assert!(valid_ado_approver_id(CAROL_GUID));
    assert!(valid_ado_approver_id("carol@northwind.example"));
    assert!(!valid_ado_approver_id("a@b"));
    assert!(!valid_ado_approver_id("carol-nickname"));

    // ScheduleRequest distinguishes omitted (preserve), explicit null (clear), and "off" (set)
    let sched_omitted: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true
    }))
    .unwrap();
    assert_eq!(sched_omitted.auditing_policy_confirmed, None);
    let sched_clear: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true,
        "auditingPolicyConfirmed": null
    }))
    .unwrap();
    assert_eq!(sched_clear.auditing_policy_confirmed, Some(None));
    let sched_off: ScheduleRequest = serde_json::from_value(json!({
        "intervalHours": 24,
        "enabled": true,
        "auditingPolicyConfirmed": "off"
    }))
    .unwrap();
    assert_eq!(
        sched_off.auditing_policy_confirmed,
        Some(Some("off".to_owned()))
    );

    // pr_needs_labels mirrors pr_approval creator matching on uniqueName even when IDs differ
    let same_unique_pr = PullRequest {
        pull_request_id: 900,
        title: None,
        status: Some("completed".to_owned()),
        target_ref_name: Some("refs/heads/main".to_owned()),
        closed_date: Some(fixed_time()),
        created_by: Some(IdentityRef {
            id: ALICE_GUID.to_owned(),
            unique_name: Some("alice@example.com".to_owned()),
            display_name: Some("Alice".to_owned()),
        }),
        closed_by: None,
        last_merge_source_commit: None,
        last_merge_commit: None,
        completion_options: None,
        reviewers: Some(vec![ReviewerVote {
            id: Some(BOB_GUID.to_owned()),
            unique_name: Some("ALICE@example.com".to_owned()),
            display_name: Some("Alice Alias".to_owned()),
            vote: Some(VOTE_APPROVED),
            is_required: Some(true),
            is_container: Some(false),
            has_declined: Some(false),
            voted_for: Vec::new(),
        }]),
    };
    assert!(pr_needs_labels(&same_unique_pr));

    // Secret redaction in Debug/logs/TokenSeal AAD binding
    let sentinel = "SUPER_SECRET_ADO_CREDENTIAL_9f8e7d6c5b4a";
    let secret = SecretMaterial::parse(sentinel).unwrap();
    let bearer = AuthHeader::bearer(sentinel).unwrap();
    let basic = AuthHeader::basic_pat(sentinel).unwrap();
    let seal = TokenSeal::fixture_seal();
    let sealed = seal.seal(WORKSPACE, ORG, &secret).expect("seal succeeds");
    assert_eq!(
        seal.open(WORKSPACE, ORG, AuthKind::EntraClientSecret, &sealed),
        Some(secret.clone())
    );
    assert_eq!(
        seal.open("ws-other", ORG, AuthKind::EntraClientSecret, &sealed),
        None
    );
    assert_eq!(
        seal.open(WORKSPACE, "other-org", AuthKind::EntraClientSecret, &sealed),
        None
    );

    let creds = Credentials {
        auth_kind: AuthKind::EntraClientSecret,
        tenant_id: Some(TEST_TENANT_ID.to_owned()),
        client_id: Some(TEST_CLIENT_ID.to_owned()),
        secret: Some(secret.clone()),
        token_endpoint_url: None,
    };
    let sink = LogSink::default();
    let make_writer = {
        let sink = sink.clone();
        move || sink.clone()
    };
    let subscriber = tracing_subscriber::fmt()
        .with_writer(make_writer)
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(?secret, ?bearer, ?basic, ?seal, ?creds, "audit log check");
    });
    let captured = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let debug_blob = format!("{secret:?} {bearer:?} {basic:?} {seal:?} {creds:?} {captured}");
    assert!(!debug_blob.contains(sentinel));
    assert!(!debug_blob.contains(&STANDARD.encode(format!(":{sentinel}"))));

    // Certificate thumbprint + invalid private key refusal
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(b"synthetic-public-certificate-der-bytes")
    );
    assert!(thumbprint(&cert_pem).is_some());
    assert_eq!(
        client_assertion(
            &cert_pem,
            TEST_CLIENT_ID,
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
        ),
        Err(AuthError::Unreadable)
    );

    // Checked arithmetic overflow guard on extreme timestamps
    let extreme_pr = ObservedPullRequest {
        pull_request: base_pr(
            999,
            ALICE_GUID,
            "alice@northwind.example",
            DateTime::<Utc>::MAX_UTC,
            vec![],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let receipt = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &extreme_pr,
        &pr_settings(Some("emergency"), Some(u16::MAX)),
        fixed_time(),
    );
    assert_eq!(receipt.verdict.outcome(), Outcome::InsufficientEvidence);

    // An approver recorded by address is kept as the resolved ID alone, also in what is replayed,
    // except where the address shows that the author approved their own change.
    let settings = pr_settings(Some("emergency"), Some(3));
    let closed_at = fixed_time() - Duration::days(10);
    for (address, kept, verdict) in [
        (
            "carol@northwind.example",
            None,
            PrVerdict::EmergencyRetroApproved,
        ),
        (
            "alice@northwind.example",
            Some("alice@northwind.example"),
            PrVerdict::EmergencyPastDeadline,
        ),
    ] {
        let observed = ObservedPullRequest {
            pull_request: base_pr(
                1000,
                ALICE_GUID,
                "alice@northwind.example",
                closed_at,
                vec![],
            ),
            labels: Some(vec!["emergency".to_owned()]),
            retrospective_approval: Some(RetrospectiveApproval {
                approver_member_id: "operator".to_owned(),
                approver_ado_id: Some(address.to_owned()),
                approver_resolved_id: Some(CAROL_GUID.to_owned()),
                approved_at: closed_at + Duration::days(1),
                reason: "Hotfix".to_owned(),
                recorded_by_name: None,
            }),
        };
        let receipt = pr_approval::evaluate_pr(
            REPO_ID,
            REPO_NAME,
            PROD_BRANCH,
            &observed,
            &settings,
            fixed_time(),
        );
        assert_eq!(receipt.verdict, verdict);
        let recorded = receipt.retrospective_approval.as_ref().unwrap();
        assert_eq!(recorded.approver_ado_id.as_deref(), kept);
        pr_approval::verify_pr_receipt(&receipt, PROD_BRANCH, &settings, fixed_time()).unwrap();
    }
}

// =============================================================================
// Rule 12 (IAN-503): azure-devops-auditing-and-stream-protection
// =============================================================================

fn judged_streams(
    probe: AuditingProbeStatus,
    sample: Option<&AuditLogSample>,
    streams_read: AuditStreamsReadStatus,
    streams: &[AuditStream],
) -> JudgedAuditingStreams {
    JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        probe,
        sample,
        None,
        None,
        streams_read,
        None,
        streams,
    )
}

fn streams_check(
    judged: &JudgedAuditingStreams,
    settings: &Settings,
    coverage: Coverage,
) -> CheckResult {
    let now = fixed_time();
    auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        Target {
            id: ORG.to_owned(),
            name: ORG.to_owned(),
        },
        judged,
        settings,
        coverage,
        now,
        now,
    )
}

#[tokio::test]
async fn ado_client_audit_log_probe_and_audit_streams_parse_and_strip_secrets() {
    let fake = FakeAdo::start().await;
    let client = fake.client(ORG).await;
    let deadline = test_deadline();
    let now = fixed_time();
    // 1. audit_log_sample sends batchSize=1 & api-version=7.1-preview.1 (validated by FakeAdo),
    //    accepts direct and value-wrapped payloads, reads the newest entry's time, and never
    //    stores raw audit event bodies.
    let raw_event_secret = "RAW-AUDIT-EVENT-SECRET-PAYLOAD-9999";
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "decoratedAuditLogEntries": [{
                "timestamp": "2026-12-07T11:30:00Z",
                "details": raw_event_secret,
                "data": {"secretToken": raw_event_secret},
                "ipAddress": "203.0.113.42"
            }],
            "hasMore": true
        })),
    );
    let sample = client
        .audit_log_sample(now, deadline)
        .await
        .expect("direct auditlog sample parses");
    assert_eq!(sample.entry_count, 1);
    assert!(sample.has_more);
    assert_eq!(
        sample.latest_timestamp,
        Some(Utc.with_ymd_and_hms(2026, 12, 7, 11, 30, 0).unwrap())
    );
    assert!(!format!("{sample:?}").contains(raw_event_secret));
    assert!(
        fake.recorded_requests()
            .iter()
            .any(|req| req.contains("/_apis/audit/auditlog?") && req.contains("batchSize=1"))
    );

    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "value": {
                "decoratedAuditLogEntries": [{"timestamp": "2026-12-07T11:45:00Z"}],
                "hasMore": false
            }
        })),
    );
    let wrapped = client
        .audit_log_sample(now, deadline)
        .await
        .expect("value-wrapped auditlog sample parses");
    assert_eq!(wrapped.entry_count, 1);
    assert!(!wrapped.has_more);

    // An entry from before the window was written while auditing was still on. It is not counted.
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "decoratedAuditLogEntries": [{"timestamp": (now - Duration::days(9)).to_rfc3339()}],
            "hasMore": true
        })),
    );
    let stale = client
        .audit_log_sample(now, deadline)
        .await
        .expect("an old entry still parses");
    assert_eq!((stale.entry_count, stale.has_more), (0, false));

    // A branch is looked up by its whole name, though the filter is a prefix.
    for (branch, found) in [
        ("main", Ok(())),
        (MISSING_BRANCH, Err(SourceError::BranchNotFound)),
    ] {
        let branch = format!("refs/heads/{branch}");
        let read = client
            .require_branch("Apps", "repo-1", &branch, deadline)
            .await;
        assert_eq!(read, found);
    }

    // Empty object `{}` without expected fields is rejected as InvalidResponse.
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({})),
    );
    assert!(matches!(
        client.audit_log_sample(now, deadline).await,
        Err(SourceError::InvalidResponse { .. })
    ));

    // An error answer is never read as "auditing is off", whatever its body says: 400 and 5xx are
    // unavailable, 403 is a missing permission, 404 is an unavailable Auditing API (for example an
    // organisation without Microsoft Entra ID), 401 is an authentication failure.
    let looks_like_off = json!({"message": "Auditing is disabled for this organization."});
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::BAD_REQUEST, looks_like_off.clone()),
    );
    assert!(matches!(
        client.audit_log_sample(now, deadline).await,
        Err(SourceError::Unavailable { .. })
    ));
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, looks_like_off.clone()),
    );
    assert!(matches!(
        client.audit_log_sample(now, deadline).await,
        Err(SourceError::MissingPermission { .. })
    ));
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::NOT_FOUND, looks_like_off),
    );
    assert_eq!(
        client.audit_log_sample(now, deadline).await.unwrap_err(),
        SourceError::AuditingUnavailable
    );
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    assert_eq!(
        client.audit_log_sample(now, deadline).await.unwrap_err(),
        SourceError::Authentication
    );

    // 2. audit_streams: collection envelope + bare array + integer ordinals + /Date(...)/ +
    //    multi-line statusReason sanitization + strict consumerInputs and displayName stripping.
    let splunk_token = "hec-secret-token-should-never-survive-001";
    let monitor_key = "azure-monitor-shared-key-never-survive-002";
    let eg_key = "event-grid-access-key-never-survive-003";
    let destination_url = "https://splunk.example:8088/services/collector-never-survive";
    fake.enqueue_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({
            "count": 3,
            "value": [
                {
                    "id": 3,
                    "displayName": destination_url,
                    "consumerType": "Splunk",
                    "consumerInputs": {
                        "SplunkEventCollectorToken": splunk_token,
                        "Url": "https://splunk.example:8088"
                    },
                    "status": 1,
                    "statusReason": null,
                    "updatedTime": "/Date(1765108800000+0000)/"
                },
                {
                    "id": 1,
                    "displayName": "Azure Monitor",
                    "consumerType": "AzureMonitorLogs",
                    "consumerInputs": {
                        "WorkspaceId": "ws-guid",
                        "SharedKey": monitor_key
                    },
                    "status": 3,
                    "statusReason": "Delivery failed\r\nHTTP 503 from workspace",
                    "updatedTime": "2026-12-07T10:00:00Z"
                },
                {
                    "id": 2,
                    "displayName": "Event Grid",
                    "consumerType": "EventGrid",
                    "consumerInputs": {
                        "EventGridTopicAccessKey": eg_key
                    },
                    "status": "backfilling",
                    "updatedTime": "2026-12-07T09:00:00Z"
                }
            ]
        })),
    );
    let streams = client
        .audit_streams(deadline)
        .await
        .expect("audit_streams envelope parses");
    assert_eq!(streams.len(), 3);
    assert_eq!(streams[0].id, 1);
    assert_eq!(streams[0].status, "disabledBySystem");
    assert_eq!(
        streams[0].status_reason.as_deref(),
        Some("Delivery failed HTTP 503 from workspace")
    );
    assert_eq!(streams[1].id, 2);
    assert_eq!(streams[1].status, "backfilling");
    assert_eq!(streams[2].id, 3);
    assert_eq!(streams[2].status, "enabled");
    assert!(streams[2].updated_time.is_some());

    // Bare array response is also accepted (matching Microsoft Learn Query All Streams sample).
    fake.enqueue_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!([
            {
                "id": 9,
                "consumerType": "Splunk",
                "consumerInputs": {"SplunkEventCollectorToken": splunk_token},
                "status": "enabled"
            }
        ])),
    );
    let bare = client
        .audit_streams(deadline)
        .await
        .expect("bare audit_streams array parses");
    assert_eq!(bare.len(), 1);
    assert_eq!(bare[0].id, 9);

    // Assert destination secrets and the display name never appear anywhere in parsed models or
    // serialized judged/check.
    let judged = judged_streams(
        AuditingProbeStatus::Enabled,
        Some(&sample),
        AuditStreamsReadStatus::Read,
        &streams,
    );
    let chk = streams_check(
        &judged,
        &Settings::defaults(auditing_streams::PARAMETERS.parameters),
        Coverage::complete(),
    );
    let serialized = format!(
        "{:?} {} {}",
        streams,
        serde_json::to_string(&judged).unwrap(),
        serde_json::to_string(&portable::export(WORKSPACE, &chk).unwrap()).unwrap()
    );
    for secret in [
        splunk_token,
        monitor_key,
        eg_key,
        destination_url,
        "consumerInputs",
    ] {
        assert!(
            !serialized.contains(secret),
            "destination secret, destination URL or consumerInputs leaked: {secret}"
        );
    }

    // Reject duplicate IDs, blank consumerType, out-of-range status ordinal, and `{}` / `{"value": null}`.
    for bad_body in [
        json!({"value": [
            {"id": 1, "consumerType": "Splunk", "status": "enabled"},
            {"id": 1, "consumerType": "EventGrid", "status": "enabled"}
        ]}),
        json!({"value": [{"id": 1, "consumerType": "   ", "status": "enabled"}]}),
        json!({"value": [{"id": 1, "consumerType": "Splunk", "status": 99}]}),
        json!({}),
        json!({"value": null}),
    ] {
        fake.enqueue_path(
            "/northwind/_apis/audit/streams",
            ScriptedResponse::ok_json(bad_body),
        );
        assert!(matches!(
            client.audit_streams(deadline).await,
            Err(SourceError::InvalidResponse { .. })
        ));
    }

    // An organization without any user left them out: nobody was compared with the people list.
    fake.enqueue_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [], "totalCount": 0})),
    );
    assert!(matches!(
        client.user_entitlements(deadline).await,
        Err(SourceError::InvalidResponse { .. })
    ));

    // 3. The projects listing states no total: a project that moved onto a page already read is
    //    noticed by a second look, and the listing counts as incomplete.
    let page = |numbers: std::ops::Range<usize>| {
        let projects: Vec<_> = numbers
            .map(|n| json!({"id": format!("project-{n}"), "name": format!("Project {n}")}))
            .collect();
        ScriptedResponse::ok_json(json!({ "value": projects }))
    };
    for response in [
        page(0..DEFAULT_TOP_PAGE_SIZE),
        page(0..0),
        page(1..DEFAULT_TOP_PAGE_SIZE + 1),
    ] {
        fake.enqueue_path("/northwind/_apis/projects", response);
    }
    assert!(matches!(
        client.projects(deadline).await,
        Err(SourceError::PaginationGap { .. })
    ));
}
