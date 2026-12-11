//! Comprehensive unit, fixture, mock-HTTP, offline-replay, 64 KiB portable-export, and
//! secret-redaction tests for all 12 Azure DevOps Services rules (IAN-216, IAN-503).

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
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::{
    Config, ENV_CLIENT_CERTIFICATE_FILE, ENV_CLIENT_ID, ENV_CLIENT_SECRET_FILE,
    ENV_DELEGATED_TOKEN_FILE, ENV_MANAGED_IDENTITY, ENV_PAT_FILE, ENV_WORKSPACE, Failure,
    TokenSeal,
    auth::{
        AuthError, AuthHeader, AuthKind, Credentials, SecretMaterial, client_assertion,
        entra_token_endpoint, thumbprint, valid_ado_approver_id, valid_email, valid_guid,
        valid_tenant_id, validate_certificate_pem,
    },
    client::{
        AdoClient, AdvSecAlert, AdvSecAlertType, AuditStream, CompletionOptions, IdentityRef,
        PolicyConfiguration, PullRequest, RetryBudget, ReviewerVote, SourceError, UnexpandedGroup,
        UserEntitlement, effective_retry_delay, parse_base_url, parse_retry_after,
        valid_organization,
    },
    constants::{
        ALL_READ_ONLY_SCOPES, AUDIT_STREAM_CONSUMER_TYPES, MIN_APPROVAL_COUNT_POLICY_TYPE_ID,
        PERM_VIEW_AUDIT_LOG, SCOPE_ADVSEC, SCOPE_AUDIT_LOG, SCOPE_CODE, SCOPE_GRAPH,
        SCOPE_MEMBER_ENTITLEMENT, SCOPE_PROJECT, SCOPE_PROJECTS_READ, SCOPE_PURPOSES,
        VOTE_APPROVED, VOTE_APPROVED_WITH_SUGGESTIONS, VOTE_NO_VOTE, VOTE_REJECTED,
        VOTE_WAITING_FOR_AUTHOR,
    },
    pr_needs_labels,
    routes::{ConnectRequest, RetrospectiveApprovalRequest, ScheduleRequest},
    rules::{
        self, ADVSEC_CRITICAL_HIGH_WITHIN_SLA, ADVSEC_SCANNING_ENABLED,
        ADVSEC_SECRET_ALERTS_RESOLVED, AUDITING_AND_STREAM_PROTECTION, AUDITING_ON,
        AdvSecReadStatus, AlertGroupSummary, CATALOG, COLLECTION_ADMINS_APPROVED,
        CREATOR_VOTE_NOT_COUNTED, IN_SCOPE_REPOSITORIES_COVERED, JUDGES, JudgedAdminMember,
        JudgedAdvSecEnablement, JudgedAdvSecSecrets, JudgedAdvSecVulns, JudgedAuditing,
        JudgedCollectionAdmins, JudgedCreatorVote, JudgedMinReviewers, JudgedProjectVisibility,
        JudgedRepoCoverage, LEGACY_PERMISSION_RULES, MERGED_PR_APPROVED, MIN_REVIEWERS_POLICY,
        PARAM_APPROVED_SERVICE_IDENTITIES, PARAMETER_INPUTS, PARAMETERS, PUBLIC_PROJECTS_APPROVED,
        RULES, Receipt, ReceiptCheckEntry, ReplayError, RepoCoverageDetails,
        USERS_LINKED_TO_CURRENT_PEOPLE,
        auditing_streams::{
            self, AuditStreamsReadStatus, AuditingProbeStatus, JudgedAuditingStreams,
        },
        normalize_ref_name,
        pr_approval::{self, ObservedPullRequest, PrVerdict, RetrospectiveApproval},
        user_is_active,
    },
    store::{
        NotCoveredReason, RepositoryDecision, StoredRepository, not_covered_repositories,
        repo_coverage_judged,
    },
    test_support::{FakeAdo, ScriptedResponse, TEST_CLIENT_ID, TEST_TENANT_ID},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Outcome, Target,
        health::{HealthChange, HealthState},
        portable::{self, Bundle},
    },
    hr_roster::{self, Person, Roster, Status as HrStatus},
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
const DAVE_GUID: &str = "dddddddd-dddd-dddd-dddd-dddddddddddd";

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

fn reviewer(
    id: &str,
    vote: i32,
    is_container: bool,
    has_declined: bool,
    voted_for: Vec<&str>,
) -> ReviewerVote {
    ReviewerVote {
        id: Some(id.to_owned()),
        unique_name: Some(format!("{id}@northwind.example")),
        display_name: Some(id.to_owned()),
        vote: Some(vote),
        is_required: Some(true),
        is_container: Some(is_container),
        has_declined: Some(has_declined),
        voted_for: voted_for.into_iter().map(str::to_owned).collect(),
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
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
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
fn catalog_rules_and_judges_cover_all_12_rules_with_no_write_or_token_admin_scopes() {
    assert_eq!(RULES.len(), 12);
    assert_eq!(CATALOG.len(), 12);
    assert_eq!(JUDGES.len(), 12);
    assert_eq!(PARAMETERS.len(), 9);
    assert_eq!(PARAMETER_INPUTS.len(), 1);
    assert_eq!(
        PARAMETER_INPUTS[0].rule_id,
        AUDITING_AND_STREAM_PROTECTION.id
    );
    assert_eq!(
        PARAMETER_INPUTS[0].key,
        auditing_streams::PARAM_REQUIRED_CONSUMER_TYPES.key
    );
    assert_eq!(
        PARAMETER_INPUTS[0].input.options,
        &AUDIT_STREAM_CONSUMER_TYPES
    );
    assert_eq!(
        AUDITING_AND_STREAM_PROTECTION.permissions,
        &[SCOPE_AUDIT_LOG, PERM_VIEW_AUDIT_LOG]
    );

    let expected_ids = [
        "ado-merged-pr-approved",
        "ado-min-reviewers-policy",
        "ado-creator-vote-not-counted",
        "ado-auditing-on",
        "ado-collection-admins-approved",
        "ado-users-linked-to-current-people",
        "ado-public-projects-approved",
        "ado-in-scope-repositories-covered",
        "ado-advsec-scanning-enabled",
        "ado-advsec-critical-high-within-sla",
        "ado-advsec-secret-alerts-resolved",
        "azure-devops-auditing-and-stream-protection",
    ];
    for (idx, expected) in expected_ids.iter().enumerate() {
        assert_eq!(RULES[idx].id, *expected);
        assert_eq!(CATALOG[idx].rule.id, *expected);
        assert_eq!(JUDGES[idx].rule_id, *expected);
        assert_eq!(RULES[idx].version, format!("{expected}@1"));
        assert!(RULES[idx].record_addressed);
        assert!(!RULES[idx].permissions.is_empty());
    }

    // No silent fallback default descriptions on minimum_approver_count or required_products.
    assert!(rules::PARAM_MIN_REVIEWERS_RANGE.default.is_none());
    assert!(rules::PARAM_ADVSEC_REQUIRED_PRODUCTS.default.is_none());
    assert!(
        !rules::PARAM_MIN_REVIEWERS_RANGE
            .description
            .contains("when unset")
    );
    assert!(
        !rules::PARAM_ADVSEC_REQUIRED_PRODUCTS
            .description
            .contains("When unset")
    );

    // NEVER request vso.tokenadministration or any write/manage scope.
    for scope in ALL_READ_ONLY_SCOPES {
        assert_ne!(scope, "vso.tokenadministration");
        assert!(!scope.contains("write"));
        assert!(!scope.ends_with("_manage"));
        assert!(!scope.contains("manage_"));
    }
    for (scope, _) in SCOPE_PURPOSES {
        assert_ne!(scope, "vso.tokenadministration");
        let lower = scope.to_ascii_lowercase();
        assert!(!lower.contains("write"));
        assert!(!lower.contains("manage settings"));
        assert!(!lower.contains("manage audit streams"));
    }
}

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

    // Zero or multiple credential sources -> refused
    assert!(
        Config::load_with(
            &private_policy,
            true,
            &lookup_from(&[(ENV_WORKSPACE, WORKSPACE)]),
            with_enc
        )
        .is_err()
    );
    let dual_source = [
        (ENV_WORKSPACE, WORKSPACE),
        (ENV_PAT_FILE, pat_file.to_str().unwrap()),
        (ENV_MANAGED_IDENTITY, "true"),
    ];
    assert!(
        Config::load_with(&private_policy, true, &lookup_from(&dual_source), with_enc).is_err()
    );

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

#[test]
fn ado_merged_pr_approved_covers_every_acceptance_case_and_replays_offline() {
    let now = fixed_time();
    let settings = pr_settings(Some("emergency"), Some(2));

    // Case 1a: Approved by another individual person (vote 10) -> Passed
    let approved = ObservedPullRequest {
        pull_request: base_pr(
            101,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(6),
            vec![reviewer(BOB_GUID, VOTE_APPROVED, false, false, vec![])],
        ),
        labels: Some(vec![]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, PROD_BRANCH, &approved, &settings, now);
    assert_eq!(r.verdict, PrVerdict::Approved);
    assert_eq!(r.verdict.outcome(), Outcome::Passed);

    // Case 1b: Individual voting for a group with vote 5 -> Passed
    let member_for_group = ObservedPullRequest {
        pull_request: base_pr(
            102,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(5),
            vec![
                reviewer("team-sec", VOTE_APPROVED, true, false, vec![]),
                reviewer(
                    CAROL_GUID,
                    VOTE_APPROVED_WITH_SUGGESTIONS,
                    false,
                    false,
                    vec!["team-sec"],
                ),
            ],
        ),
        labels: Some(vec![]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &member_for_group,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::Approved);
    assert_eq!(r.reviewers[1].voted_for, vec!["team-sec"]);

    // Case 2: Creator-only approval -> Failed
    let creator_only = ObservedPullRequest {
        pull_request: base_pr(
            103,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(4),
            vec![reviewer(ALICE_GUID, VOTE_APPROVED, false, false, vec![])],
        ),
        labels: Some(vec!["feature".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &creator_only,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::CreatorOnlyApproval);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 3: Rejected (-10) but completed -> Failed
    let rejected = ObservedPullRequest {
        pull_request: base_pr(
            104,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(4),
            vec![
                reviewer(BOB_GUID, VOTE_APPROVED, false, false, vec![]),
                reviewer(DAVE_GUID, VOTE_REJECTED, false, false, vec![]),
            ],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, PROD_BRANCH, &rejected, &settings, now);
    assert_eq!(r.verdict, PrVerdict::RejectedByReviewer);

    // Case 4: Group container approval ONLY -> Failed
    let group_only = ObservedPullRequest {
        pull_request: base_pr(
            105,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(4),
            vec![reviewer("team-sec", VOTE_APPROVED, true, false, vec![])],
        ),
        labels: Some(vec![]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, PROD_BRANCH, &group_only, &settings, now);
    assert_eq!(r.verdict, PrVerdict::GroupOnlyApproval);

    // Case 5: Emergency inside window -> InsufficientEvidence (NEVER Pass)
    let emergency_inside = ObservedPullRequest {
        pull_request: base_pr(
            106,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(12),
            vec![reviewer(BOB_GUID, VOTE_NO_VOTE, false, false, vec![])],
        ),
        labels: Some(vec!["EMERGENCY".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_inside,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::EmergencyInsideWindow);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);
    assert!(r.verdict.should_retain_open_emergency());

    // Case 6a: Emergency past window -> Failed
    let emergency_past = ObservedPullRequest {
        pull_request: base_pr(
            107,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::days(3),
            vec![reviewer(
                BOB_GUID,
                VOTE_WAITING_FOR_AUTHOR,
                false,
                false,
                vec![],
            )],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_past,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);

    // Case 6b: Independent GUID retrospective approval within [closed_date, deadline] -> Passed
    let emergency_retro_ok = ObservedPullRequest {
        pull_request: base_pr(
            108,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::days(3),
            vec![],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-carol".to_owned(),
            approver_ado_id: Some(CAROL_GUID.to_owned()),
            approver_resolved_id: None,
            approved_at: now - Duration::days(2),
            reason: "Verified hotfix diff after incident #42".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_retro_ok,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::EmergencyRetroApproved);
    assert_eq!(r.verdict.outcome(), Outcome::Passed);

    // Case 6c: Pre-merge retrospective approval (approved_at < closed_date) -> NOT valid!
    let pre_merge_retro = ObservedPullRequest {
        pull_request: base_pr(
            1080,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::days(3),
            vec![],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-carol".to_owned(),
            approver_ado_id: Some(CAROL_GUID.to_owned()),
            approver_resolved_id: None,
            approved_at: now - Duration::days(4),
            reason: "Backdated pre-merge".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &pre_merge_retro,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);

    // Case 6d: Self retrospective approval -> NOT valid!
    let emergency_self_retro = ObservedPullRequest {
        pull_request: base_pr(
            109,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::days(3),
            vec![],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-alice".to_owned(),
            approver_ado_id: Some(ALICE_GUID.to_owned()),
            approver_resolved_id: None,
            approved_at: now - Duration::days(2),
            reason: "Self approval".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_self_retro,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);

    // Case 6e: Unverifiable retrospective approver (missing approver_ado_id, malformed `"a@b"`,
    // nickname, or email when creator lacks uniqueName) -> InsufficientEvidence INSIDE deadline,
    // and MUST FAIL (`Outcome::Failed` / `EmergencyPastDeadline`) once deadline passes (325-48)!
    for (approver_ado_id, creator_has_email) in [
        (None, true),
        (Some("carol-nickname"), true),
        (Some("a@b"), true),
        (Some("carol@northwind.example"), false),
    ] {
        let mut pr = base_pr(
            1095,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(6),
            vec![],
        );
        if !creator_has_email {
            pr.created_by.as_mut().unwrap().unique_name = None;
        }
        let obs = ObservedPullRequest {
            pull_request: pr.clone(),
            labels: Some(vec!["emergency".to_owned()]),
            retrospective_approval: Some(RetrospectiveApproval {
                approver_member_id: "mem-carol".to_owned(),
                approver_ado_id: approver_ado_id.map(str::to_owned),
                approver_resolved_id: None,
                approved_at: now - Duration::hours(2),
                reason: "Reviewed".to_owned(),
            }),
        };
        let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, PROD_BRANCH, &obs, &settings, now);
        assert_eq!(r.verdict, PrVerdict::RetroApproverUnverifiable);
        assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);
        assert!(r.verdict.should_retain_open_emergency());
        assert!(r.verdict.summary().contains("provider IDs"));

        // Past deadline (closed 3 days ago, 2-day window) -> Outcome::Failed!
        let mut expired_obs = obs;
        expired_obs.pull_request.closed_date = Some(now - Duration::days(3));
        expired_obs
            .retrospective_approval
            .as_mut()
            .unwrap()
            .approved_at = now - Duration::days(2);
        let expired = pr_approval::evaluate_pr(
            REPO_ID,
            REPO_NAME,
            PROD_BRANCH,
            &expired_obs,
            &settings,
            now,
        );
        assert_eq!(expired.verdict, PrVerdict::EmergencyPastDeadline);
        assert_eq!(expired.verdict.outcome(), Outcome::Failed);
        assert!(!expired.verdict.should_retain_open_emergency());
    }

    // Case 6e-ii: Resolved GUID on email approver proves independence even when creator lacks
    // `uniqueName`, and catches self-approval when resolved GUID equals creator GUID (325-48).
    {
        let mut pr_no_email = base_pr(
            1096,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::days(3),
            vec![],
        );
        pr_no_email.created_by.as_mut().unwrap().unique_name = None;
        let obs_resolved_ok = ObservedPullRequest {
            pull_request: pr_no_email.clone(),
            labels: Some(vec!["emergency".to_owned()]),
            retrospective_approval: Some(RetrospectiveApproval {
                approver_member_id: "mem-carol".to_owned(),
                approver_ado_id: Some("carol@northwind.example".to_owned()),
                approver_resolved_id: Some(CAROL_GUID.to_owned()),
                approved_at: now - Duration::days(2),
                reason: "Verified by Carol".to_owned(),
            }),
        };
        assert_eq!(
            pr_approval::evaluate_pr(
                REPO_ID,
                REPO_NAME,
                PROD_BRANCH,
                &obs_resolved_ok,
                &settings,
                now
            )
            .verdict,
            PrVerdict::EmergencyRetroApproved
        );
        let obs_resolved_self = ObservedPullRequest {
            pull_request: pr_no_email,
            labels: Some(vec!["emergency".to_owned()]),
            retrospective_approval: Some(RetrospectiveApproval {
                approver_member_id: "mem-alice".to_owned(),
                approver_ado_id: Some("alice@northwind.example".to_owned()),
                approver_resolved_id: Some(ALICE_GUID.to_owned()),
                approved_at: now - Duration::days(2),
                reason: "Self alias".to_owned(),
            }),
        };
        assert_eq!(
            pr_approval::evaluate_pr(
                REPO_ID,
                REPO_NAME,
                PROD_BRANCH,
                &obs_resolved_self,
                &settings,
                now
            )
            .verdict,
            PrVerdict::EmergencyPastDeadline
        );
    }

    // Case 6f: Non-completed PR status or mismatched targetRefName -> fail closed (325-28)!
    let mut active_pr = approved.clone();
    active_pr.pull_request.status = Some("active".to_owned());
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, PROD_BRANCH, &active_pr, &settings, now);
    assert_eq!(r.verdict, PrVerdict::InvalidStatusOrTargetBranch);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);

    let mut wrong_branch = approved.clone();
    wrong_branch.pull_request.target_ref_name = Some("refs/heads/develop".to_owned());
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &wrong_branch,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::InvalidStatusOrTargetBranch);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);

    // Case 7a-c: Unreadable labels & unset settings name the exact parameter keys
    let labels_unreadable = ObservedPullRequest {
        pull_request: base_pr(
            111,
            ALICE_GUID,
            "alice@northwind.example",
            now - Duration::hours(2),
            vec![],
        ),
        labels: None,
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &labels_unreadable,
        &settings,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::LabelsUnreadable);

    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_inside,
        &pr_settings(None, Some(2)),
        now,
    );
    assert_eq!(r.verdict, PrVerdict::MissingEmergencyLabelSetting);
    assert!(r.verdict.summary().contains("emergency_label"));

    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        PROD_BRANCH,
        &emergency_inside,
        &pr_settings(Some("emergency"), None),
        now,
    );
    assert_eq!(r.verdict, PrVerdict::MissingRetroApprovalTimeSetting);
    assert!(r.verdict.summary().contains("retrospective_approval_days"));

    // Case 7d: Truncated PR listing -> InsufficientEvidence
    let (res, _, _) = pr_approval::check_result(
        WORKSPACE,
        REPO_ID,
        REPO_NAME,
        Some(PROD_BRANCH.to_owned()),
        false,
        std::slice::from_ref(&approved),
        &settings,
        Coverage::interrupted(true, CoverageReason::PaginationGap),
        Some(now - Duration::days(7)),
        now - Duration::seconds(5),
        now,
    );
    assert_portable_replay(&res, Outcome::InsufficientEvidence);

    // Case 8: Passing repo replays via Bundle AND Receipt, and catches pr_receipts tampering!
    let (pass_res, pass_eval, fitted_judged) = pr_approval::check_result(
        WORKSPACE,
        REPO_ID,
        REPO_NAME,
        Some(PROD_BRANCH.to_owned()),
        true,
        &[approved, member_for_group, emergency_retro_ok],
        &settings,
        Coverage::complete(),
        Some(now - Duration::days(7)),
        now - Duration::seconds(5),
        now,
    );
    assert_portable_replay(&pass_res, Outcome::Passed);
    assert_eq!(pass_eval.passed_count, 3);
    assert_eq!(pass_eval.failed_count, 0);

    let receipt = Receipt {
        organization: ORG.to_owned(),
        started_at: now - Duration::seconds(5),
        finished_at: now,
        pr_receipts: pass_eval.receipts,
        entries: vec![ReceiptCheckEntry {
            rule_id: MERGED_PR_APPROVED.id.to_owned(),
            rule_version: MERGED_PR_APPROVED.version.to_owned(),
            target_id: REPO_ID.to_owned(),
            target_name: REPO_NAME.to_owned(),
            coverage_state: "complete".to_owned(),
            coverage_reasons: vec![],
            outcome: Outcome::Passed,
            settings: pass_res.settings().to_vec(),
            judged: serde_json::to_value(&fitted_judged).unwrap(),
        }],
    };
    let replayed = receipt.replay().expect("Receipt replays offline");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].outcome, Outcome::Passed);

    // Tampering with recorded outcome fails replay.
    let mut tampered = receipt.clone();
    tampered.entries[0].outcome = Outcome::Failed;
    assert!(matches!(
        tampered.replay(),
        Err(ReplayError::OutcomeMismatch { .. })
    ));

    // Tampering with pr_receipts (verdict, deleted receipt, AND raw evidence: reviewers,
    // closed_date, labels, status) fails replay (325-43, 325-62).
    let mut tampered_pr_verdict = receipt.clone();
    tampered_pr_verdict.pr_receipts[0].verdict = PrVerdict::Unapproved;
    assert!(matches!(
        tampered_pr_verdict.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_reviewers = receipt.clone();
    tampered_reviewers.pr_receipts[0].reviewers.clear();
    assert!(matches!(
        tampered_reviewers.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_reviewer_vote = receipt.clone();
    tampered_reviewer_vote.pr_receipts[0].reviewers[0].vote = Some(VOTE_REJECTED);
    assert!(matches!(
        tampered_reviewer_vote.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_closed_date = receipt.clone();
    tampered_closed_date.pr_receipts[2].closed_date = Some(now - Duration::days(30));
    assert!(matches!(
        tampered_closed_date.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_labels = receipt.clone();
    tampered_labels.pr_receipts[2].labels.clear();
    assert!(matches!(
        tampered_labels.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_status = receipt.clone();
    tampered_status.pr_receipts[0].status = Some("active".to_owned());
    assert!(matches!(
        tampered_status.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    let mut tampered_pr_deleted = receipt;
    tampered_pr_deleted.pr_receipts.pop();
    assert!(matches!(
        tampered_pr_deleted.replay(),
        Err(ReplayError::PrReceiptMismatch(_))
    ));

    // Tampering with exported Bundle fails portable verification.
    let mut bundle: Bundle = portable::export(WORKSPACE, &pass_res).unwrap();
    bundle.record["outcome"] = json!("failed");
    assert!(bundle.replay_judged(RULES, &JUDGES).is_err());
}

// =============================================================================
// 3. Remaining 10 Critical Rules (Pass, Fail, InsufficientEvidence, 325-22/26/28)
// =============================================================================

#[test]
fn ado_min_reviewers_and_creator_vote_rules_enforce_range_bounds_and_policy_type_id() {
    let now = fixed_time();
    let target = Target {
        id: REPO_ID.to_owned(),
        name: REPO_NAME.to_owned(),
    };
    let good_policy = PolicyConfiguration {
        id: 1,
        is_enabled: Some(true),
        is_blocking: Some(true),
        is_deleted: Some(false),
        policy_type_id: Some(MIN_APPROVAL_COUNT_POLICY_TYPE_ID.to_owned()),
        minimum_approver_count: Some(2),
        creator_vote_counts: Some(false),
        reset_on_source_push: Some(true),
        allow_downvotes: Some(false),
    };
    let unset_min_settings = Settings::defaults(rules::MIN_REVIEWERS_PARAMS.parameters);
    let range_2_to_3 = unset_min_settings.clone().with(
        rules::PARAM_MIN_REVIEWERS_RANGE.key,
        ParamValue::Range { min: 2, max: 3 },
    );
    let invalid_zero_min = unset_min_settings.clone().with(
        rules::PARAM_MIN_REVIEWERS_RANGE.key,
        ParamValue::Range { min: 0, max: 3 },
    );

    let judged_good = JudgedMinReviewers::from_policies(
        Some(PROD_BRANCH.to_owned()),
        true,
        std::slice::from_ref(&good_policy),
    );

    // Unset minimum_approver_count -> InsufficientEvidence naming the parameter (325-22)
    let unset_res = rules::min_reviewers_check(
        target.clone(),
        &judged_good,
        &unset_min_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&unset_res, Outcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_res.blocking_settings(),
        &[rules::PARAM_MIN_REVIEWERS_RANGE.key]
    );
    assert!(
        unset_res.observations()[0]
            .detail
            .contains("minimum_approver_count")
    );

    // Invalid min=0 is NOT coerced to 1 -> InsufficientEvidence naming the parameter (325-22)
    let zero_res = rules::min_reviewers_check(
        target.clone(),
        &judged_good,
        &invalid_zero_min,
        Coverage::complete(),
        now,
        now,
    );
    assert_eq!(zero_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        zero_res.observations()[0]
            .detail
            .contains("minimum_approver_count")
    );

    // Within [2, 3] -> PASS
    let pass_res = rules::min_reviewers_check(
        target.clone(),
        &judged_good,
        &range_2_to_3,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass_res, Outcome::Passed);

    // Below min (1 < 2) -> FAIL
    let mut below_policy = good_policy.clone();
    below_policy.minimum_approver_count = Some(1);
    let below_res = rules::min_reviewers_check(
        target.clone(),
        &JudgedMinReviewers::from_policies(Some(PROD_BRANCH.to_owned()), true, &[below_policy]),
        &range_2_to_3,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&below_res, Outcome::Failed);

    // Above max (4 > 3) -> FAIL (both min AND max enforced!)
    let mut above_policy = good_policy.clone();
    above_policy.minimum_approver_count = Some(4);
    let above_res = rules::min_reviewers_check(
        target.clone(),
        &JudgedMinReviewers::from_policies(Some(PROD_BRANCH.to_owned()), true, &[above_policy]),
        &range_2_to_3,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&above_res, Outcome::Failed);

    // Policy with policy_type_id: None NEVER qualifies (325-28)!
    let mut missing_type = good_policy.clone();
    missing_type.policy_type_id = None;
    let missing_type_min = rules::min_reviewers_check(
        target.clone(),
        &JudgedMinReviewers::from_policies(
            Some(PROD_BRANCH.to_owned()),
            true,
            std::slice::from_ref(&missing_type),
        ),
        &range_2_to_3,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&missing_type_min, Outcome::Failed);

    let missing_type_creator = rules::creator_vote_check(
        target.clone(),
        &JudgedCreatorVote::from_policies(Some(PROD_BRANCH.to_owned()), true, &[missing_type]),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&missing_type_creator, Outcome::InsufficientEvidence);

    // Creator vote not counted: PASS, FAIL, INSUFFICIENT
    let res = rules::creator_vote_check(
        target.clone(),
        &JudgedCreatorVote::from_policies(
            Some(PROD_BRANCH.to_owned()),
            true,
            std::slice::from_ref(&good_policy),
        ),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Passed);

    let mut self_ok = good_policy.clone();
    self_ok.creator_vote_counts = Some(true);
    let res = rules::creator_vote_check(
        target.clone(),
        &JudgedCreatorVote::from_policies(Some(PROD_BRANCH.to_owned()), true, &[self_ok]),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Failed);

    let mut missing_creator = good_policy;
    missing_creator.creator_vote_counts = None;
    let res = rules::creator_vote_check(
        target,
        &JudgedCreatorVote::from_policies(Some(PROD_BRANCH.to_owned()), true, &[missing_creator]),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::InsufficientEvidence);
}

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
            api_auditing_disabled: false,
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
            api_auditing_disabled: false,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&empty, Outcome::InsufficientEvidence);

    let confirmed_off = rules::auditing_check(
        target.clone(),
        &JudgedAuditing {
            audit_log_read: true,
            entry_count: 0,
            has_more: false,
            read_permission: Some(true),
            auditing_policy_confirmed: Some("off".to_owned()),
            api_note: None,
            api_auditing_disabled: false,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&confirmed_off, Outcome::Failed);

    let api_disabled = rules::auditing_check(
        target,
        &JudgedAuditing {
            audit_log_read: false,
            entry_count: 0,
            has_more: false,
            read_permission: None,
            auditing_policy_confirmed: None,
            api_note: Some("Azure DevOps reported auditing is disabled".to_owned()),
            api_auditing_disabled: true,
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&api_disabled, Outcome::Failed);

    // Pre-IAN-503 JSON without `apiAuditingDisabled` must still deserialize cleanly.
    let legacy_json = json!({
        "auditLogRead": true,
        "entryCount": 1,
        "hasMore": false,
        "readPermission": true,
        "auditingPolicyConfirmed": null,
        "apiNote": null
    });
    let legacy: JudgedAuditing = serde_json::from_value(legacy_json).unwrap();
    assert!(!legacy.api_auditing_disabled);
    assert_eq!(rules::evaluate_auditing(&legacy).0, Outcome::Passed);
}

#[test]
fn ado_collection_admins_approved_handles_sp_ambiguous_entra_and_empty_principal() {
    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let settings = Settings::defaults(rules::COLLECTION_ADMINS_PARAMS.parameters).with(
        rules::PARAM_APPROVED_COLLECTION_ADMINS.key,
        ParamValue::Names {
            names: vec![
                "alice@northwind.example".to_owned(),
                TEST_CLIENT_ID.to_owned(),
            ],
        },
    );
    let alice = JudgedAdminMember {
        descriptor: "msa.alice".to_owned(),
        application_id: None,
        principal_name: Some("Alice@Northwind.example".to_owned()),
        mail_address: Some("alice@northwind.example".to_owned()),
        origin_id: None,
    };
    let approved_sp = JudgedAdminMember {
        descriptor: "aadsp.ci-deployer".to_owned(),
        application_id: Some(TEST_CLIENT_ID.to_owned()),
        principal_name: Some("ci-deployer".to_owned()),
        mail_address: None,
        origin_id: Some(CAROL_GUID.to_owned()),
    };

    // PASS: approved user + approved aadsp. service principal matched by application_id (325-25)
    let (pass, _) = rules::collection_admins_check(
        WORKSPACE,
        target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            pca_ambiguous: false,
            total_members: 2,
            unexpanded_group_count: 0,
            unresolved_member_count: 0,
            members: vec![alice.clone(), approved_sp],
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        },
        &[],
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass, Outcome::Passed);

    // FAIL: unapproved admin with empty principalName: "" still exports and replays cleanly (325-44)
    let blank_unapproved = JudgedAdminMember {
        descriptor: "msa.eve".to_owned(),
        application_id: None,
        principal_name: Some("   ".to_owned()),
        mail_address: Some("".to_owned()),
        origin_id: None,
    };
    let (fail, _) = rules::collection_admins_check(
        WORKSPACE,
        target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            pca_ambiguous: false,
            total_members: 2,
            unexpanded_group_count: 0,
            unresolved_member_count: 0,
            members: vec![alice.clone(), blank_unapproved],
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        },
        &[],
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&fail, Outcome::Failed);

    // INSUFFICIENT: ambiguous PCA group fails closed (325-25)
    let (ambig, _) = rules::collection_admins_check(
        WORKSPACE,
        target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: false,
            pca_ambiguous: true,
            total_members: 0,
            unexpanded_group_count: 0,
            unresolved_member_count: 0,
            members: vec![],
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        },
        &[],
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&ambig, Outcome::InsufficientEvidence);

    // INSUFFICIENT: nested Entra group cannot be expanded by Azure DevOps Graph
    let (entra_gap, _) = rules::collection_admins_check(
        WORKSPACE,
        target,
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            pca_ambiguous: false,
            total_members: 1,
            unexpanded_group_count: 1,
            unresolved_member_count: 0,
            members: vec![alice],
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        },
        &[UnexpandedGroup {
            descriptor: "aadgp.platform-admins".to_owned(),
            display_name: "Entra Platform Admins".to_owned(),
            origin: Some("aad".to_owned()),
            reason: "nested Microsoft Entra group is not expanded by Azure DevOps Graph".to_owned(),
        }],
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&entra_gap, Outcome::InsufficientEvidence);
}

#[test]
fn ado_users_linked_covers_every_account_user_status_and_empty_principal() {
    // Verify EVERY AccountUserStatus variant per Microsoft Learn (325-26)
    assert!(user_is_active(Some("active")));
    assert!(user_is_active(Some("Active")));
    assert!(user_is_active(Some("pending")));
    assert!(user_is_active(Some("expired")));
    assert!(user_is_active(None));
    assert!(user_is_active(Some("unexpectedFutureStatus")));
    assert!(!user_is_active(Some("disabled")));
    assert!(!user_is_active(Some("deleted")));
    assert!(!user_is_active(Some("pendingDisabled")));
    assert!(!user_is_active(Some("PENDINGDISABLED")));
    assert!(!user_is_active(Some("none")));

    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let hr = hr_roster::Recorded {
        provider: crate::connector_contract::Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![
                Person {
                    id: "p-alice".to_owned(),
                    status: HrStatus::Active,
                    source_status: "ACTIVE".to_owned(),
                    start_date: None,
                    end_date: None,
                    work_email: Some("alice@northwind.example".to_owned()),
                    manager_id: None,
                    department: None,
                    title: None,
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
                Person {
                    id: "p-bob".to_owned(),
                    status: HrStatus::Leaver,
                    source_status: "TERMINATED".to_owned(),
                    start_date: None,
                    end_date: None,
                    work_email: Some("bob@northwind.example".to_owned()),
                    manager_id: None,
                    department: None,
                    title: None,
                    sources: Vec::new(),
                    country: None,
                    candidate_id: None,
                    screening: None,
                },
            ],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let mk_user =
        |id: &str, principal: Option<&str>, mail: Option<&str>, status: &str| UserEntitlement {
            id: id.to_owned(),
            descriptor: Some(format!("aad.{id}")),
            principal_name: principal.map(str::to_owned),
            mail_address: mail.map(str::to_owned),
            display_name: Some(id.to_owned()),
            origin: Some("aad".to_owned()),
            subject_kind: Some("user".to_owned()),
            access_level_status: Some(status.to_owned()),
            license_display_name: Some("Basic".to_owned()),
            last_accessed_date: Some(now),
        };
    let alice = mk_user(
        "u-alice",
        Some("alice@northwind.example"),
        Some("alice@northwind.example"),
        "active",
    );
    let sp = mk_user("sp-build-bot", Some("sp-build-bot"), None, "pending");
    let deleted_leaver = mk_user(
        "u-del",
        Some("bob@northwind.example"),
        Some("bob@northwind.example"),
        "pendingDisabled",
    );
    let expired_leaver = mk_user(
        "u-exp",
        Some("bob@northwind.example"),
        Some("bob@northwind.example"),
        "expired",
    );
    let empty_principal_unmatched = mk_user("u-blank", Some(""), Some("   "), "active");

    let service_settings = Settings::defaults(rules::USERS_LINKED_PARAMS.parameters).with(
        rules::PARAM_APPROVED_SERVICE_IDENTITIES.key,
        ParamValue::Names {
            names: vec![
                "sp-build-bot".to_owned(),
                // Even if accidentally listed, HR Leaver must STILL fail!
                "bob@northwind.example".to_owned(),
            ],
        },
    );

    // PASS: active HR person + pending approved SP + pendingDisabled leaver excluded
    let (judged_pass, findings_pass) = rules::build_judged_users_linked(
        true,
        Some(3),
        &[alice.clone(), sp, deleted_leaver],
        Some(&hr),
    );
    let (pass, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_pass,
        &findings_pass,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass, Outcome::Passed);

    // FAIL: expired status IS active -> matches HR Leaver -> Failed!
    let (judged_fail, findings_fail) = rules::build_judged_users_linked(
        true,
        Some(2),
        &[alice.clone(), expired_leaver],
        Some(&hr),
    );
    let (fail, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_fail,
        &findings_fail,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&fail, Outcome::Failed);

    // FAIL with empty principalName: "" falls back to user.id and replays cleanly (325-44)
    let (judged_blank, findings_blank) = rules::build_judged_users_linked(
        true,
        Some(2),
        &[alice.clone(), empty_principal_unmatched],
        Some(&hr),
    );
    let (blank_fail, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_blank,
        &findings_blank,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&blank_fail, Outcome::Failed);

    // INSUFFICIENT: NO HR people source connected
    let (judged_no_hr, findings_no_hr) = rules::build_judged_users_linked(
        true,
        Some(1),
        std::slice::from_ref(&alice),
        hr_roster::LatestRef::None,
    );
    let (no_hr, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_no_hr,
        &findings_no_hr,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&no_hr, Outcome::InsufficientEvidence);
    assert!(
        no_hr
            .observations()
            .iter()
            .any(|o| o.detail.contains("no HR people connector"))
    );

    // Legacy JudgedUsersLinked JSON without `hrConflictingProviders` still deserializes and replays.
    let legacy_json = serde_json::to_value(&judged_no_hr).unwrap();
    assert!(legacy_json.get("hrConflictingProviders").is_none());
    let restored_legacy: rules::JudgedUsersLinked =
        serde_json::from_value(legacy_json.clone()).unwrap();
    assert!(restored_legacy.hr_conflicting_providers.is_empty());
    assert_eq!(
        rules::evaluate_users_linked(&restored_legacy, &service_settings)
            .unwrap()
            .0,
        Outcome::InsufficientEvidence
    );

    // INSUFFICIENT: multiple active HR sources fail closed and replay via portable bundle.
    let conflict = hr_roster::Latest::Multiple(vec![
        crate::connector_contract::Provider::Bamboohr,
        crate::connector_contract::Provider::Deel,
    ]);
    let (judged_conflict, findings_conflict) =
        rules::build_judged_users_linked(true, Some(1), &[alice], &conflict);
    let (multi_hr, fitted_conflict) = rules::users_linked_check(
        WORKSPACE,
        target,
        &judged_conflict,
        &findings_conflict,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&multi_hr, Outcome::InsufficientEvidence);
    assert_eq!(
        fitted_conflict.hr_conflicting_providers,
        vec![
            crate::connector_contract::Provider::Bamboohr,
            crate::connector_contract::Provider::Deel,
        ]
    );
    assert!(
        multi_hr
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(
        multi_hr
            .observations()
            .iter()
            .any(|o| o.detail.contains("BambooHR and Deel") && o.detail.contains("Disconnect"))
    );
}

#[test]
fn ado_users_linked_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    use crate::connector_contract::Provider;

    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let mk_person = |id: &str, status: HrStatus, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let mk_user = |id: &str, email: &str| UserEntitlement {
        id: id.to_owned(),
        descriptor: Some(format!("aad.{id}")),
        principal_name: Some(email.to_owned()),
        mail_address: Some(email.to_owned()),
        display_name: Some(id.to_owned()),
        origin: Some("aad".to_owned()),
        subject_kind: Some("user".to_owned()),
        access_level_status: Some("active".to_owned()),
        license_display_name: Some("Basic".to_owned()),
        last_accessed_date: Some(now),
    };
    let confirmed_none_svc = Settings::new(vec![crate::test_settings::Setting {
        key: rules::PARAM_APPROVED_SERVICE_IDENTITIES.key.to_owned(),
        label: rules::PARAM_APPROVED_SERVICE_IDENTITIES.label.to_owned(),
        state: State::None,
    }]);

    // 1. Two active HR sources (BambooHR + Deel): disjoint people + active-overrides-leaver -> Pass
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b1", HrStatus::Active, "alice@northwind.example"),
                    mk_person("b2", HrStatus::Active, "overlap@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("d1", HrStatus::Active, "bob@northwind.example"),
                    mk_person("d2", HrStatus::Leaver, "overlap@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let users = vec![
        mk_user("u-alice", "alice@northwind.example"),
        mk_user("u-bob", "bob@northwind.example"),
        mk_user("u-overlap", "overlap@northwind.example"),
    ];
    let (judged_ok, ctx_ok) = rules::build_judged_users_linked(true, Some(3), &users, &composed);
    let (res_ok, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_ok,
        &ctx_ok,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_ok, Outcome::Passed);
    assert!(
        res_ok
            .observations()
            .iter()
            .any(|o| o.key == "users-linked-summary" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        res_ok
            .observations()
            .iter()
            .any(|o| o.label.contains("alice@northwind.example") && o.detail.contains("BambooHR"))
    );
    assert!(
        res_ok
            .observations()
            .iter()
            .any(|o| o.label.contains("bob@northwind.example") && o.detail.contains("Deel"))
    );
    assert!(
        res_ok
            .observations()
            .iter()
            .any(|o| o.label.contains("overlap@northwind.example")
                && o.detail.contains("BambooHR and Deel"))
    );

    // 2. Conflicting person between sources emits hr-roster-conflict-0, prevents false Pass ->
    //    InsufficientEvidence, and preserves Failed when another non-conflicting leaver fails.
    let conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b1", HrStatus::Active, "alice@northwind.example"),
                    mk_person("b2", HrStatus::Active, "carol@northwind.example"),
                    mk_person("b3", HrStatus::Leaver, "leaver@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d2",
                    HrStatus::NotStarted,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (judged_conf, ctx_conf) = rules::build_judged_users_linked(
        true,
        Some(2),
        &[
            mk_user("u-alice", "alice@northwind.example"),
            mk_user("u-carol", "carol@northwind.example"),
        ],
        &conflicted,
    );
    let (res_conf, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_conf,
        &ctx_conf,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_conf, Outcome::InsufficientEvidence);
    assert!(
        res_conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );

    let (judged_fail, ctx_fail) = rules::build_judged_users_linked(
        true,
        Some(2),
        &[
            mk_user("u-carol", "carol@northwind.example"),
            mk_user("u-leaver", "leaver@northwind.example"),
        ],
        &conflicted,
    );
    let (res_fail, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_fail,
        &ctx_fail,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_fail, Outcome::Failed);
    assert!(
        res_fail
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) reports HR conflicts
    //    instead of "empty roster" and replays offline.
    let all_conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person("b1", HrStatus::Active, "carol@northwind.example")],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d1",
                    HrStatus::NotStarted,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (judged_all_conf, ctx_all_conf) = rules::build_judged_users_linked(
        true,
        Some(1),
        &[mk_user("u-carol", "carol@northwind.example")],
        &all_conflicted,
    );
    assert!(!judged_all_conf.hr_roster_empty);
    assert_eq!(judged_all_conf.hr_roster_conflict_count, 1);
    let (res_all_conf, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_all_conf,
        &ctx_all_conf,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_all_conf, Outcome::InsufficientEvidence);
    assert!(
        res_all_conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );
    assert!(
        !res_all_conf
            .observations()
            .iter()
            .any(|o| o.detail.contains("roster is empty"))
    );

    // 4. Incomplete source in multi-HR composition names the incomplete HR provider.
    let partial = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person("b1", HrStatus::Active, "alice@northwind.example")],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (judged_partial, ctx_partial) = rules::build_judged_users_linked(
        true,
        Some(1),
        &[mk_user("u-alice", "alice@northwind.example")],
        &partial,
    );
    let (res_partial, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_partial,
        &ctx_partial,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_partial, Outcome::InsufficientEvidence);
    assert!(
        res_partial
            .observations()
            .iter()
            .any(|o| o.key == "users-linked-summary"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );

    // 5. Aliased user whose mail_address matches a conflicting HR person and whose principal_name
    //    hits a Leaver (or vice versa) yields ConflictingHr (InsufficientEvidence), never Failed.
    for (mail, principal) in [
        ("carol@northwind.example", "leaver@northwind.example"),
        ("leaver@northwind.example", "carol@northwind.example"),
    ] {
        let mut aliased = mk_user("u-aliased", mail);
        aliased.mail_address = Some(mail.to_owned());
        aliased.principal_name = Some(principal.to_owned());
        let (judged_aliased, ctx_aliased) =
            rules::build_judged_users_linked(true, Some(1), &[aliased], &conflicted);
        assert_eq!(judged_aliased.leaver_count, 0);
        assert_eq!(judged_aliased.hr_conflict_user_count, 1);
        let (res_aliased, _) = rules::users_linked_check(
            WORKSPACE,
            target.clone(),
            &judged_aliased,
            &ctx_aliased,
            &confirmed_none_svc,
            Coverage::complete(),
            now,
            now,
        );
        assert_portable_replay(&res_aliased, Outcome::InsufficientEvidence);
    }
}

#[test]
fn ado_users_linked_reports_undecided_users_and_omitted_matched_users_accurately() {
    use crate::connector_contract::Provider;

    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let mk_person = |id: &str, status: HrStatus, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let mk_user = |id: &str, email: &str| UserEntitlement {
        id: id.to_owned(),
        descriptor: Some(format!("aad.{id}")),
        principal_name: Some(email.to_owned()),
        mail_address: Some(email.to_owned()),
        display_name: Some(id.to_owned()),
        origin: Some("aad".to_owned()),
        subject_kind: Some("user".to_owned()),
        access_level_status: Some("active".to_owned()),
        license_display_name: Some("Basic".to_owned()),
        last_accessed_date: Some(now),
    };
    let confirmed_none_svc = Settings::new(vec![crate::test_settings::Setting {
        key: rules::PARAM_APPROVED_SERVICE_IDENTITIES.key.to_owned(),
        label: rules::PARAM_APPROVED_SERVICE_IDENTITIES.label.to_owned(),
        state: State::None,
    }]);

    // 1. (412-33) Two active ADO accounts matching 1 HR conflict report 2 undecided users and 1
    //    conflicting HR record (never substituting conflict count for undecided user count).
    let one_conflict = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-alice", HrStatus::Active, "alice@northwind.example"),
                    mk_person("b-carol", HrStatus::Active, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (judged_two_users, ctx_two_users) = rules::build_judged_users_linked(
        true,
        Some(2),
        &[
            mk_user("u-carol-1", "carol@northwind.example"),
            mk_user("u-carol-2", "carol@northwind.example"),
        ],
        &one_conflict,
    );
    assert_eq!(judged_two_users.hr_conflict_user_count, 2);
    assert_eq!(judged_two_users.hr_roster_conflict_count, 1);
    let (res_two_users, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_two_users,
        &ctx_two_users,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_two_users, Outcome::InsufficientEvidence);
    let summary_two = res_two_users
        .observations()
        .iter()
        .find(|o| o.key == "users-linked-summary")
        .unwrap();
    assert!(
        summary_two
            .detail
            .contains("0 failed, 2 undecided (1 conflicting HR record(s))"),
        "{}",
        summary_two.detail
    );

    // 1b. (412-33) Zero ADO accounts hitting the 1 HR conflict still returns InsufficientEvidence
    //     and reports 0 undecided users alongside 1 conflicting HR record.
    let (judged_zero_hit, ctx_zero_hit) = rules::build_judged_users_linked(
        true,
        Some(1),
        &[mk_user("u-alice", "alice@northwind.example")],
        &one_conflict,
    );
    assert_eq!(judged_zero_hit.hr_conflict_user_count, 0);
    assert_eq!(judged_zero_hit.hr_roster_conflict_count, 1);
    let (res_zero_hit, _) = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_zero_hit,
        &ctx_zero_hit,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res_zero_hit, Outcome::InsufficientEvidence);
    let summary_zero = res_zero_hit
        .observations()
        .iter()
        .find(|o| o.key == "users-linked-summary")
        .unwrap();
    assert!(
        summary_zero
            .detail
            .contains("0 failed, 0 undecided (1 conflicting HR record(s))"),
        "{}",
        summary_zero.detail
    );

    // 2. (412-34) Large passing multi-HR org emits `matched-users-omitted` (never mislabeling
    //    omitted matched users as `users-omitted` / "user finding(s)").
    let bhr_people: Vec<Person> = (0..200)
        .map(|i| {
            mk_person(
                &format!("b-{i}"),
                HrStatus::Active,
                &format!("b-{i}@northwind.example"),
            )
        })
        .collect();
    let deel_people: Vec<Person> = (0..200)
        .map(|i| {
            mk_person(
                &format!("d-{i}"),
                HrStatus::Active,
                &format!("d-{i}@northwind.example"),
            )
        })
        .collect();
    let large_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: bhr_people,
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: deel_people,
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let mut large_users = Vec::with_capacity(400);
    for i in 0..200 {
        large_users.push(mk_user(
            &format!("u-b-{i}"),
            &format!("b-{i}@northwind.example"),
        ));
        large_users.push(mk_user(
            &format!("u-d-{i}"),
            &format!("d-{i}@northwind.example"),
        ));
    }
    let (judged_large, ctx_large) =
        rules::build_judged_users_linked(true, Some(400), &large_users, &large_multi);
    let (res_large, _) = rules::users_linked_check(
        WORKSPACE,
        target,
        &judged_large,
        &ctx_large,
        &confirmed_none_svc,
        Coverage::complete(),
        now,
        now,
    );
    assert!(portable::fits(WORKSPACE, &res_large));
    assert_portable_replay(&res_large, Outcome::Passed);
    let omitted_matched = res_large
        .observations()
        .iter()
        .find(|o| o.key == "matched-users-omitted")
        .expect("large multi-HR passing org must emit matched-users-omitted");
    assert!(
        omitted_matched
            .detail
            .contains("additional matched user(s) omitted to fit export size"),
        "{}",
        omitted_matched.detail
    );
    assert!(
        !res_large
            .observations()
            .iter()
            .any(|o| o.key == "users-omitted" || o.detail.contains("user finding(s)")),
        "passing org with zero findings must not emit users-omitted finding notice"
    );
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
    let (judged_fail, details_fail) = repo_coverage_judged(&[renamed, undecided], true);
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
}

#[test]
fn ado_advsec_three_rules_require_products_and_treat_unlicensed_and_null_as_insufficient() {
    let now = fixed_time();
    let target = Target {
        id: REPO_ID.to_owned(),
        name: REPO_NAME.to_owned(),
    };
    let unset_scan_settings = Settings::defaults(rules::ADVSEC_SCANNING_PARAMS.parameters);
    let scan_settings = unset_scan_settings.clone().with(
        rules::PARAM_ADVSEC_REQUIRED_PRODUCTS.key,
        ParamValue::Names {
            names: vec!["code_security".to_owned(), "secret_protection".to_owned()],
        },
    );
    let vuln_settings = Settings::defaults(rules::ADVSEC_VULNS_PARAMS.parameters)
        .with(
            rules::PARAM_ADVSEC_CRITICAL_DAYS.key,
            ParamValue::Days { days: 7 },
        )
        .with(
            rules::PARAM_ADVSEC_HIGH_DAYS.key,
            ParamValue::Days { days: 30 },
        );
    let secret_settings = Settings::defaults(rules::ADVSEC_SECRETS_PARAMS.parameters).with(
        rules::PARAM_ADVSEC_SECRET_DAYS.key,
        ParamValue::Days { days: 1 },
    );

    let all_on = JudgedAdvSecEnablement {
        read_status: AdvSecReadStatus::Read,
        code_security_enabled: Some(true),
        secret_protection_enabled: Some(true),
        block_pushes: Some(true),
        code_security_last_changed: Some(now),
        secret_protection_last_changed: Some(now),
    };

    // Unset required_products -> InsufficientEvidence naming required_products (325-22)
    let scan_unset = rules::advsec_scanning_check(
        target.clone(),
        &all_on,
        &unset_scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_unset, Outcome::InsufficientEvidence);
    assert!(
        scan_unset.observations()[0]
            .detail
            .contains("required_products")
    );

    // PASS
    let scan_pass = rules::advsec_scanning_check(
        target.clone(),
        &all_on,
        &scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_pass, Outcome::Passed);

    // FAIL (explicitly false)
    let scan_fail = rules::advsec_scanning_check(
        target.clone(),
        &JudgedAdvSecEnablement {
            code_security_enabled: Some(false),
            ..all_on.clone()
        },
        &scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_fail, Outcome::Failed);

    // INSUFFICIENT: OutOfLicence & null flag
    let scan_unlicensed = rules::advsec_scanning_check(
        target.clone(),
        &JudgedAdvSecEnablement::unavailable(AdvSecReadStatus::OutOfLicence),
        &scan_settings,
        Coverage::interrupted(false, CoverageReason::OutOfLicence),
        now,
        now,
    );
    assert_portable_replay(&scan_unlicensed, Outcome::InsufficientEvidence);

    let scan_null = rules::advsec_scanning_check(
        target.clone(),
        &JudgedAdvSecEnablement {
            code_security_enabled: None,
            ..all_on
        },
        &scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_null, Outcome::InsufficientEvidence);

    // Rule 10: ado-advsec-critical-high-within-sla
    let fresh_crit = AdvSecAlert {
        alert_id: 1,
        alert_type: "dependency".to_owned(),
        severity: "critical".to_owned(),
        state: "active".to_owned(),
        first_seen_date: Some(now - Duration::days(3)),
        last_seen_date: Some(now),
        title: Some("CVE-1".to_owned()),
        validity_status: None,
    };
    let overdue_high = AdvSecAlert {
        alert_id: 2,
        alert_type: "code".to_owned(),
        severity: "high".to_owned(),
        state: "active".to_owned(),
        first_seen_date: Some(now - Duration::days(45)),
        last_seen_date: Some(now),
        title: Some("SQLi".to_owned()),
        validity_status: None,
    };

    let vuln_pass = rules::advsec_vulns_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical: AlertGroupSummary::from_alerts(std::slice::from_ref(&fresh_crit)),
            high: AlertGroupSummary::default(),
        },
        std::slice::from_ref(&fresh_crit),
        &[],
        &vuln_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&vuln_pass, Outcome::Passed);

    let vuln_fail = rules::advsec_vulns_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical: AlertGroupSummary::from_alerts(std::slice::from_ref(&fresh_crit)),
            high: AlertGroupSummary::from_alerts(std::slice::from_ref(&overdue_high)),
        },
        std::slice::from_ref(&fresh_crit),
        std::slice::from_ref(&overdue_high),
        &vuln_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&vuln_fail, Outcome::Failed);

    // Rule 11: ado-advsec-secret-alerts-resolved
    let overdue_secret = AdvSecAlert {
        alert_id: 99,
        alert_type: "secret".to_owned(),
        severity: "critical".to_owned(),
        state: "active".to_owned(),
        first_seen_date: Some(now - Duration::days(5)),
        last_seen_date: Some(now),
        title: Some("Exposed token".to_owned()),
        validity_status: Some("active".to_owned()),
    };
    let sec_pass = rules::advsec_secrets_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(true),
            listing_complete: true,
            secrets: AlertGroupSummary::default(),
        },
        &[],
        &secret_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_pass, Outcome::Passed);

    let sec_fail = rules::advsec_secrets_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(true),
            listing_complete: true,
            secrets: AlertGroupSummary::from_alerts(std::slice::from_ref(&overdue_secret)),
        },
        std::slice::from_ref(&overdue_secret),
        &secret_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_fail, Outcome::Failed);

    let sec_off = rules::advsec_secrets_check(
        WORKSPACE,
        target,
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(false),
            listing_complete: true,
            secrets: AlertGroupSummary::default(),
        },
        &[],
        &secret_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_off, Outcome::InsufficientEvidence);

    assert_eq!(ADVSEC_SCANNING_ENABLED.id, "ado-advsec-scanning-enabled");
    assert_eq!(
        ADVSEC_CRITICAL_HIGH_WITHIN_SLA.id,
        "ado-advsec-critical-high-within-sla"
    );
    assert_eq!(
        ADVSEC_SECRET_ALERTS_RESOLVED.id,
        "ado-advsec-secret-alerts-resolved"
    );
    assert_eq!(MIN_REVIEWERS_POLICY.id, "ado-min-reviewers-policy");
    assert_eq!(CREATOR_VOTE_NOT_COUNTED.id, "ado-creator-vote-not-counted");
    assert_eq!(AUDITING_ON.id, "ado-auditing-on");
    assert_eq!(
        COLLECTION_ADMINS_APPROVED.id,
        "ado-collection-admins-approved"
    );
    assert_eq!(
        USERS_LINKED_TO_CURRENT_PEOPLE.id,
        "ado-users-linked-to-current-people"
    );
    assert_eq!(PUBLIC_PROJECTS_APPROVED.id, "ado-public-projects-approved");
    assert_eq!(
        IN_SCOPE_REPOSITORIES_COVERED.id,
        "ado-in-scope-repositories-covered"
    );
}

// =============================================================================
// 4. Large-Population 64 KiB Portable Export & Offline Replay Guarantee (325-14)
// =============================================================================

#[test]
fn large_population_checks_fit_64_kib_portable_export_and_verify_judged() {
    let now = fixed_time();
    let org_target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let repo_target = Target {
        id: REPO_ID.to_owned(),
        name: REPO_NAME.to_owned(),
    };

    // 1. 900 completed PRs (300 approved + 600 unapproved emergency PRs -> genuinely exceeds
    //    64 KiB before trimming so Phase 2 PR trimming MUST run and fold omitted_failed! 325-63)
    let mut big_prs = Vec::with_capacity(900);
    for idx in 1..=300i64 {
        big_prs.push(ObservedPullRequest {
            pull_request: base_pr(
                idx,
                ALICE_GUID,
                "alice@northwind.example",
                now - Duration::hours(idx),
                vec![reviewer(BOB_GUID, VOTE_APPROVED, false, false, vec![])],
            ),
            labels: Some(vec![]),
            retrospective_approval: None,
        });
    }
    for idx in 301..=900i64 {
        big_prs.push(ObservedPullRequest {
            pull_request: base_pr(
                idx,
                ALICE_GUID,
                "alice@northwind.example",
                now - Duration::days(5),
                vec![],
            ),
            labels: Some(vec![
                "emergency".to_owned(),
                format!("incident-response-tracking-ticket-{idx:04}"),
            ]),
            retrospective_approval: None,
        });
    }
    let (pr_res, pr_eval, pr_judged) = pr_approval::check_result(
        WORKSPACE,
        REPO_ID,
        REPO_NAME,
        Some(PROD_BRANCH.to_owned()),
        true,
        &big_prs,
        &pr_settings(Some("emergency"), Some(2)),
        Coverage::complete(),
        Some(now - Duration::days(30)),
        now - Duration::seconds(5),
        now,
    );
    assert_portable_replay(&pr_res, Outcome::Failed);
    assert!(
        pr_judged.omitted_failed > 0,
        "Phase 2 must trim unapproved_prs and fold omitted count into omitted_failed"
    );
    assert!(
        pr_judged.unapproved_prs.len() < 600,
        "Phase 2 must trim unapproved_prs below 600 (got {})",
        pr_judged.unapproved_prs.len()
    );
    assert_eq!(
        pr_judged.unapproved_prs.len() + pr_judged.omitted_failed,
        600,
        "retained + omitted_failed must equal total unapproved PRs"
    );
    // Receipt::replay() also verifies trimmed JudgedRepoPrs against full pr_receipts!
    let big_receipt = Receipt {
        organization: ORG.to_owned(),
        started_at: now - Duration::seconds(5),
        finished_at: now,
        pr_receipts: pr_eval.receipts,
        entries: vec![ReceiptCheckEntry {
            rule_id: MERGED_PR_APPROVED.id.to_owned(),
            rule_version: MERGED_PR_APPROVED.version.to_owned(),
            target_id: REPO_ID.to_owned(),
            target_name: REPO_NAME.to_owned(),
            coverage_state: "complete".to_owned(),
            coverage_reasons: vec![],
            outcome: Outcome::Failed,
            settings: pr_res.settings().to_vec(),
            judged: serde_json::to_value(&pr_judged).unwrap(),
        }],
    };
    big_receipt
        .replay()
        .expect("large trimmed PR receipt replays offline");

    // 2. 500 PCA members -> trims observations + judged members to <= 64 KiB
    let members: Vec<JudgedAdminMember> = (0..500)
        .map(|i| JudgedAdminMember {
            descriptor: format!("aad.very-long-descriptor-identifier-{i:04}"),
            application_id: None,
            principal_name: Some(format!("admin-member-{i:04}@northwind.example")),
            mail_address: Some(format!("admin-member-{i:04}@northwind.example")),
            origin_id: Some(format!("00000000-0000-0000-0000-{i:012}")),
        })
        .collect();
    let pca_settings = Settings::defaults(rules::COLLECTION_ADMINS_PARAMS.parameters).with(
        rules::PARAM_APPROVED_COLLECTION_ADMINS.key,
        ParamValue::Names {
            names: vec!["admin-member-0000@northwind.example".to_owned()],
        },
    );
    let (pca_res, pca_judged) = rules::collection_admins_check(
        WORKSPACE,
        org_target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            pca_ambiguous: false,
            total_members: members.len(),
            unexpanded_group_count: 0,
            unresolved_member_count: 0,
            members,
            omitted_approved_count: 0,
            omitted_unapproved_count: 0,
        },
        &[],
        &pca_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pca_res, Outcome::Failed);
    assert!(pca_judged.omitted_approved_count + pca_judged.omitted_unapproved_count > 0);

    // 3. 600 unmatched active users -> trims observations + judged unmatched_users to <= 64 KiB
    let hr = hr_roster::Recorded {
        provider: crate::connector_contract::Provider::Rippling,
        roster: Roster {
            as_of: now,
            complete: true,
            people: vec![Person {
                id: "p-1".to_owned(),
                status: HrStatus::Active,
                source_status: "ACTIVE".to_owned(),
                start_date: None,
                end_date: None,
                work_email: Some("known@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let big_users: Vec<UserEntitlement> = (0..600)
        .map(|i| UserEntitlement {
            id: format!("00000000-1111-2222-3333-{i:012}"),
            descriptor: Some(format!("aad.user-descriptor-payload-{i:04}")),
            principal_name: Some(format!("unmatched-user-{i:04}@northwind.example")),
            mail_address: Some(format!("unmatched-user-{i:04}@northwind.example")),
            display_name: Some(format!("User {i}")),
            origin: Some("aad".to_owned()),
            subject_kind: Some("user".to_owned()),
            access_level_status: Some("active".to_owned()),
            license_display_name: Some("Basic".to_owned()),
            last_accessed_date: Some(now),
        })
        .collect();
    let (judged_u, findings_u) =
        rules::build_judged_users_linked(true, Some(600), &big_users, Some(&hr));
    let svc_none = Settings::new(vec![crate::test_settings::Setting {
        key: rules::PARAM_APPROVED_SERVICE_IDENTITIES.key.to_owned(),
        label: rules::PARAM_APPROVED_SERVICE_IDENTITIES.label.to_owned(),
        state: State::None,
    }]);
    let (u_res, u_fitted) = rules::users_linked_check(
        WORKSPACE,
        org_target.clone(),
        &judged_u,
        &findings_u,
        &svc_none,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&u_res, Outcome::Failed);
    assert!(u_fitted.omitted_unmatched_failed_count > 0);

    // 4. 600 undecided repositories -> constant-size JudgedRepoCoverage + trimmed observations
    let big_repos: Vec<StoredRepository> = (0..600)
        .map(|i| StoredRepository {
            repository_id: format!("repo-{i:04}"),
            project_id: "proj-1".to_owned(),
            project_name: "Core".to_owned(),
            name: format!("service-component-repository-{i:04}"),
            default_branch: Some(PROD_BRANCH.to_owned()),
            production_branch: None,
            is_disabled: Some(false),
            is_fork: Some(false),
            is_in_maintenance: Some(false),
            web_url: None,
            accessible: true,
            decision: None,
            decided_name: None,
            out_of_scope_reason: None,
            decided_at: None,
            last_seen_at: now,
        })
        .collect();
    let (rc_judged, rc_details) = repo_coverage_judged(&big_repos, true);
    let rc_res = rules::repos_covered_check(
        WORKSPACE,
        org_target,
        &rc_judged,
        &rc_details,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&rc_res, Outcome::Failed);

    // 5 & 6. 600 overdue AdvSec vulns & 600 overdue AdvSec secret alerts -> constant-size judged!
    let big_alerts: Vec<AdvSecAlert> = (1..=600i64)
        .map(|i| AdvSecAlert {
            alert_id: i,
            alert_type: "code".to_owned(),
            severity: "critical".to_owned(),
            state: "active".to_owned(),
            first_seen_date: Some(now - Duration::days(30)),
            last_seen_date: Some(now),
            title: Some(format!("Finding #{i}")),
            validity_status: Some("active".to_owned()),
        })
        .collect();
    let vuln_settings = Settings::defaults(rules::ADVSEC_VULNS_PARAMS.parameters)
        .with(
            rules::PARAM_ADVSEC_CRITICAL_DAYS.key,
            ParamValue::Days { days: 7 },
        )
        .with(
            rules::PARAM_ADVSEC_HIGH_DAYS.key,
            ParamValue::Days { days: 30 },
        );
    let vuln_res = rules::advsec_vulns_check(
        WORKSPACE,
        repo_target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical: AlertGroupSummary::from_alerts(&big_alerts),
            high: AlertGroupSummary::default(),
        },
        &big_alerts,
        &[],
        &vuln_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&vuln_res, Outcome::Failed);

    let sec_settings = Settings::defaults(rules::ADVSEC_SECRETS_PARAMS.parameters).with(
        rules::PARAM_ADVSEC_SECRET_DAYS.key,
        ParamValue::Days { days: 1 },
    );
    let sec_res = rules::advsec_secrets_check(
        WORKSPACE,
        repo_target,
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(true),
            listing_complete: true,
            secrets: AlertGroupSummary::from_alerts(&big_alerts),
        },
        &big_alerts,
        &sec_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_res, Outcome::Failed);
}

// =============================================================================
// 5. Mock HTTP Server Tests: Real Cert PS256 JWT, PAT, Nullable Arrays,
//    100-item Projects Page, PCA aadsp. & Error Propagation, Transport Hardening
// =============================================================================

#[tokio::test]
async fn mock_server_classifies_401_203_403_429_body_cap_and_rfc9110_retry_after() {
    let fake = FakeAdo::start().await;
    let client = fake.client(ORG).await;
    let deadline = test_deadline();
    let projects_path = "/northwind/_apis/projects";

    // RFC 9110 Retry-After parser: delay-seconds, IMF-fixdate, RFC 850, asctime, and past date
    let base = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    assert_eq!(
        parse_retry_after("15", base),
        Some(StdDuration::from_secs(15))
    );
    assert_eq!(
        parse_retry_after("Mon, 07 Dec 2026 12:00:12 GMT", base),
        Some(StdDuration::from_secs(12))
    );
    assert_eq!(
        parse_retry_after("Monday, 07-Dec-26 12:00:08 GMT", base),
        Some(StdDuration::from_secs(8))
    );
    assert_eq!(
        parse_retry_after("Mon Dec  7 12:00:05 2026", base),
        Some(StdDuration::from_secs(5))
    );
    assert_eq!(
        parse_retry_after("Mon, 07 Dec 2026 11:59:00 GMT", base),
        Some(StdDuration::ZERO)
    );
    // >= 1s backoff floor on Retry-After: 0 / past HTTP-date and connect retry budget = 1 (325-29)
    assert_eq!(
        effective_retry_delay(Some(StdDuration::ZERO), 0, RetryBudget::run()),
        Some(StdDuration::from_secs(1))
    );
    assert_eq!(
        effective_retry_delay(Some(StdDuration::from_secs(6)), 0, RetryBudget::connect()),
        None
    );
    assert_eq!(
        effective_retry_delay(Some(StdDuration::from_secs(1)), 1, RetryBudget::connect()),
        None
    );

    // 401 -> Authentication
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    assert_eq!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::Authentication
    );

    // 203 HTML sign-in page -> Authentication
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::html(
            StatusCode::NON_AUTHORITATIVE_INFORMATION,
            "<html>Sign in</html>",
        ),
    );
    assert_eq!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::Authentication
    );

    // 403 -> MissingPermission naming exact scope
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    match client.projects(deadline).await.unwrap_err() {
        SourceError::MissingPermission { scope, detail } => {
            assert!(scope.contains("vso.project"));
            assert!(detail.contains("vso.project"));
        }
        other => panic!("expected MissingPermission, got {other:?}"),
    }

    // 429 with HTTP-date Retry-After in past + 200 OK -> retries and succeeds
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::TOO_MANY_REQUESTS, json!({}))
            .header("retry-after", "Mon, 07 Dec 2026 11:00:00 GMT"),
    );
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "p1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    let projects = client
        .projects(deadline)
        .await
        .expect("429 retries cleanly");
    assert_eq!(projects.len(), 1);

    // 429 with Retry-After: 60 (> 30s limit) -> immediate RateLimited
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::TOO_MANY_REQUESTS, json!({}))
            .header("retry-after", "60"),
    );
    assert_eq!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::RateLimited {
            retry_after: Some(60)
        }
    );

    // Stream-capped response body rejects oversized payloads (325-29)
    let small_cap_client = client.clone().with_max_response_bytes(64);
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::raw_json(
            format!(
                r#"{{"value":[{{"id":"p1","name":"{}"}}]}}"#,
                "x".repeat(200)
            )
            .into_bytes(),
        ),
    );
    assert_eq!(
        small_cap_client.projects(deadline).await.unwrap_err(),
        SourceError::ResponseTooLarge
    );

    // Required ValueList.value rejects `{}` and `{"value": null}` (325-7)
    fake.enqueue_path(projects_path, ScriptedResponse::ok_json(json!({})));
    assert!(matches!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({"value": null})),
    );
    assert!(matches!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));

    // Exact 100-item final continuation-token page on projects() terminates cleanly (325-23)!
    let page1: Vec<Value> = (0..100)
        .map(|i| json!({"id": format!("p-{i:03}"), "name": format!("Proj{i}"), "visibility": "private", "state": "wellFormed"}))
        .collect();
    let page2: Vec<Value> = (100..200)
        .map(|i| json!({"id": format!("p-{i:03}"), "name": format!("Proj{i}"), "visibility": "private", "state": "wellFormed"}))
        .collect();
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({"count": 100, "value": page1})).continuation("tok-2"),
    );
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({"count": 100, "value": page2})),
    );
    let all_projects = client
        .projects(deadline)
        .await
        .expect("exact 100-item final continuation page terminates cleanly");
    assert_eq!(all_projects.len(), 200);

    // 325-63: ADO HTTP PR `$top`/`$skip` multi-page pagination & truncation detection via FakeAdo!
    let pr_path = "/northwind/Core/_apis/git/repositories/r-paged/pullrequests";
    let make_pr_json = |id: i64| {
        json!({
            "pullRequestId": id,
            "status": "completed",
            "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
            "closedDate": fixed_time().to_rfc3339(),
            "targetRefName": PROD_BRANCH,
            "reviewers": [{"id": BOB_GUID, "vote": 10, "isContainer": false, "hasDeclined": false}]
        })
    };
    let pr_page_1: Vec<Value> = (1..=100).map(make_pr_json).collect();
    let pr_page_2: Vec<Value> = (101..=200).map(make_pr_json).collect();
    let pr_page_3: Vec<Value> = (201..=225).map(make_pr_json).collect();
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": pr_page_1})),
    );
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": pr_page_2})),
    );
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": pr_page_3})),
    );
    let paged_prs = client
        .completed_pull_requests(
            "Core",
            "r-paged",
            PROD_BRANCH,
            fixed_time() - Duration::days(30),
            fixed_time(),
            deadline,
        )
        .await
        .expect("3-page $top/$skip PR listing succeeds");
    assert_eq!(paged_prs.len(), 225);
    let recorded = fake.recorded_requests();
    assert!(
        recorded
            .iter()
            .any(|r| r.contains(pr_path) && r.contains("%24skip=0"))
    );
    assert!(
        recorded
            .iter()
            .any(|r| r.contains(pr_path) && r.contains("%24skip=100"))
    );
    assert!(
        recorded
            .iter()
            .any(|r| r.contains(pr_path) && r.contains("%24skip=200"))
    );

    // Stuck PR pagination (page 2 repeats page 1 IDs -> new_in_page == 0) -> PaginationGap!
    let dup_page: Vec<Value> = (1..=100).map(make_pr_json).collect();
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": dup_page.clone()})),
    );
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": dup_page})),
    );
    assert!(matches!(
        client
            .completed_pull_requests(
                "Core",
                "r-paged",
                PROD_BRANCH,
                fixed_time() - Duration::days(30),
                fixed_time(),
                deadline,
            )
            .await
            .unwrap_err(),
        SourceError::PaginationGap { .. }
    ));

    // Oversized PR page (> $top = 100) -> PaginationGap!
    let huge_page: Vec<Value> = (1..=101).map(make_pr_json).collect();
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": huge_page})),
    );
    assert!(matches!(
        client
            .completed_pull_requests(
                "Core",
                "r-paged",
                PROD_BRANCH,
                fixed_time() - Duration::days(30),
                fixed_time(),
                deadline,
            )
            .await
            .unwrap_err(),
        SourceError::PaginationGap { .. }
    ));

    // 325-62: Blank upstream IDs and non-positive pullRequestId rejected as InvalidResponse!
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({"value": [{"id": "  ", "name": "Core"}]})),
    );
    assert!(matches!(
        client.projects(deadline).await.unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));
    fake.enqueue_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({"value": [{"id": "", "name": "api"}]})),
    );
    assert!(matches!(
        client
            .repositories("p1", "Core", deadline)
            .await
            .unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));
    fake.enqueue_path(
        pr_path,
        ScriptedResponse::ok_json(json!({"value": [make_pr_json(0)]})),
    );
    assert!(matches!(
        client
            .completed_pull_requests(
                "Core",
                "r-paged",
                PROD_BRANCH,
                fixed_time() - Duration::days(30),
                fixed_time(),
                deadline,
            )
            .await
            .unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));
    fake.enqueue_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [{"id": "   "}], "totalCount": 1})),
    );
    assert!(matches!(
        client.user_entitlements(deadline).await.unwrap_err(),
        SourceError::InvalidResponse { .. }
    ));

    // 404 on AdvSec -> AdvSecNotEnabled, 404 on Auditing -> AuditingUnavailable
    assert_eq!(
        client
            .project_advsec_enablement("Core", deadline)
            .await
            .unwrap_err(),
        SourceError::AdvSecNotEnabled
    );
    assert_eq!(
        client
            .audit_log_sample(fixed_time() - Duration::days(7), fixed_time(), deadline)
            .await
            .unwrap_err(),
        SourceError::AuditingUnavailable
    );

    // 403 on Graph, Entitlements, Audit, AdvSec, Repos name their exact required scopes
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.graph_groups(deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_GRAPH
    ));
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.user_entitlements(deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_MEMBER_ENTITLEMENT
    ));
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.audit_log_sample(fixed_time() - Duration::days(1), fixed_time(), deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope.contains(SCOPE_AUDIT_LOG)
    ));
    fake.set_path(
        "/northwind/Core/_apis/alert/repositories/r1/alerts",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.advsec_alerts("Core", "r1", AdvSecAlertType::Secret, deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope.contains(SCOPE_ADVSEC)
    ));
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.repositories("p1", "Core", deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_CODE
    ));
}

#[tokio::test]
async fn mock_server_covers_real_rsa_cert_ps256_pat_all_endpoints_null_arrays_and_pca_sp() {
    let fake = FakeAdo::start().await;
    let deadline = test_deadline();

    // 1. Real RSA-2048 EntraClientCertificate PS256 JWT signing & verification against FakeAdo (325-40)
    let (combined_pem, pubkey_pem) = generate_test_rsa_cert_and_pubkey();
    assert!(validate_certificate_pem(&combined_pem).is_ok());
    let expected_x5t_s256 = thumbprint(&combined_pem).expect("x5t#S256 computed");
    let cert_creds = Credentials {
        auth_kind: AuthKind::EntraClientCertificate,
        tenant_id: Some(TEST_TENANT_ID.to_owned()),
        client_id: Some(TEST_CLIENT_ID.to_owned()),
        secret: SecretMaterial::parse_pem(&combined_pem),
        token_endpoint_url: Some(fake.entra_token_url()),
    };
    let cert_client = AdoClient::connect(fake.hosts(), ORG.to_owned(), &cert_creds, deadline)
        .await
        .expect("EntraClientCertificate token exchange succeeds");
    let form = fake
        .last_token_form()
        .expect("token endpoint received PS256 assertion");
    let jwt = form.get("client_assertion").expect("client_assertion sent");
    let header = decode_header(jwt).expect("valid JWT header");
    assert_eq!(header.alg, Algorithm::PS256);
    assert_eq!(header.x5t_s256.as_deref(), Some(expected_x5t_s256.as_str()));
    let mut validation = Validation::new(Algorithm::PS256);
    validation.set_audience(&[fake.entra_token_url().as_str()]);
    validation.set_issuer(&[TEST_CLIENT_ID]);
    let decoded = decode::<Value>(
        jwt,
        &DecodingKey::from_rsa_pem(pubkey_pem.as_bytes()).unwrap(),
        &validation,
    )
    .expect("PS256 JWT signature verifies against certificate public key");
    assert_eq!(decoded.claims["sub"], TEST_CLIENT_ID);

    // 2. Real PAT HTTP Basic Authorization verified by FakeAdo (325-40)
    let pat_fake = FakeAdo::start().await;
    let pat = "pat-sentinel-xyz-9911";
    pat_fake.expect_authorization(&format!("Basic {}", STANDARD.encode(format!(":{pat}"))));
    pat_fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "p1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    let pat_creds = Credentials {
        auth_kind: AuthKind::Pat,
        tenant_id: None,
        client_id: None,
        secret: SecretMaterial::parse(pat),
        token_endpoint_url: None,
    };
    let pat_client = AdoClient::connect(pat_fake.hosts(), ORG.to_owned(), &pat_creds, deadline)
        .await
        .expect("PAT client connects");
    assert_eq!(pat_client.projects(deadline).await.unwrap().len(), 1);

    // 3. Managed identity (IMDS) flow
    let mi_creds = Credentials {
        auth_kind: AuthKind::EntraManagedIdentity,
        tenant_id: None,
        client_id: Some(TEST_CLIENT_ID.to_owned()),
        secret: None,
        token_endpoint_url: Some(fake.imds_token_url()),
    };
    let mi_client = AdoClient::connect(fake.hosts(), ORG.to_owned(), &mi_creds, deadline)
        .await
        .expect("managed identity token acquired");

    // 4. Explicit JSON `null` nullable arrays deserialize cleanly (325-7) across endpoints:
    //    votedFor: null, decoratedAuditLogEntries: null, actions: null, items: null,
    //    reposEnablementStatus: null
    let now = fixed_time();
    fake.set_path(
        "/northwind/Core/_apis/git/repositories/r1/pullrequests",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 42,
                "title": "Fix race",
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": now.to_rfc3339(),
                "targetRefName": PROD_BRANCH,
                "reviewers": [{
                    "id": BOB_GUID,
                    "uniqueName": "bob@northwind.example",
                    "vote": 10,
                    "isRequired": true,
                    "isContainer": false,
                    "hasDeclined": false,
                    "votedFor": null
                }]
            }]
        })),
    );
    let prs = cert_client
        .completed_pull_requests(
            "Core",
            "r1",
            PROD_BRANCH,
            now - Duration::days(7),
            now,
            deadline,
        )
        .await
        .expect("PR with votedFor: null parses");
    assert_eq!(prs.len(), 1);
    assert!(prs[0].reviewers.as_ref().unwrap()[0].voted_for.is_empty());

    // pull_request_detail & pull_request_labels (325-40)
    fake.set_path(
        "/northwind/Core/_apis/git/repositories/r1/pullrequests/42",
        ScriptedResponse::ok_json(json!({
            "pullRequestId": 42,
            "status": "completed",
            "completionOptions": {"bypassPolicy": true, "bypassReason": "Hotfix"}
        })),
    );
    let detail = cert_client
        .pull_request_detail("Core", "r1", 42, deadline)
        .await
        .unwrap();
    assert_eq!(detail.completion_options.unwrap().bypass_policy, Some(true));

    fake.set_path(
        "/northwind/Core/_apis/git/repositories/r1/pullrequests/42/labels",
        ScriptedResponse::ok_json(json!({
            "value": [
                {"name": "emergency", "active": true},
                {"name": "removed-label", "active": false}
            ]
        })),
    );
    assert_eq!(
        cert_client
            .pull_request_labels("Core", "r1", 42, deadline)
            .await
            .unwrap(),
        vec!["emergency".to_owned()]
    );

    // min_reviewer_policies (325-40)
    fake.set_path(
        "/northwind/Core/_apis/git/policy/configurations",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": 7,
                "isEnabled": true,
                "isBlocking": true,
                "isDeleted": false,
                "type": {"id": MIN_APPROVAL_COUNT_POLICY_TYPE_ID},
                "settings": {"minimumApproverCount": 2, "creatorVoteCounts": false}
            }]
        })),
    );
    let policies = cert_client
        .min_reviewer_policies("Core", "r1", PROD_BRANCH, deadline)
        .await
        .unwrap();
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0].minimum_approver_count, Some(2));

    // audit_log_sample with decoratedAuditLogEntries: null (325-7) & audit_log_read_permission
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "decoratedAuditLogEntries": null,
            "hasMore": false
        })),
    );
    let audit = cert_client
        .audit_log_sample(now - Duration::days(7), now, deadline)
        .await
        .unwrap();
    assert_eq!(audit.entry_count, 0);

    fake.set_path(
        "/northwind/_apis/securitynamespaces/a6cc6381-a1ca-4b36-b3c1-4e65211e82b6",
        ScriptedResponse::ok_json(json!({"value": [{"actions": null}]})),
    );
    assert_eq!(
        cert_client
            .audit_log_read_permission(deadline)
            .await
            .unwrap(),
        None
    );
    fake.set_path(
        "/northwind/_apis/securitynamespaces/a6cc6381-a1ca-4b36-b3c1-4e65211e82b6",
        ScriptedResponse::ok_json(json!({"value": [{"actions": [{"name": "Read", "bit": 1}]}]})),
    );
    fake.set_path(
        "/northwind/_apis/permissions/a6cc6381-a1ca-4b36-b3c1-4e65211e82b6/1",
        ScriptedResponse::ok_json(json!({"value": [true]})),
    );
    assert_eq!(
        cert_client
            .audit_log_read_permission(deadline)
            .await
            .unwrap(),
        Some(true)
    );

    // user_entitlements with items: null and totalCount: 0 (325-7) + truncation check
    fake.enqueue_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": null, "totalCount": 0})),
    );
    let empty_users = mi_client.user_entitlements(deadline).await.unwrap();
    assert!(empty_users.users.is_empty());

    fake.enqueue_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [{"id": "u1"}], "totalCount": 5})),
    );
    assert!(matches!(
        mi_client.user_entitlements(deadline).await.unwrap_err(),
        SourceError::PaginationGap { .. }
    ));

    // project_advsec_enablement with reposEnablementStatus: null & repo_advsec_enablement
    fake.set_path(
        "/northwind/Core/_apis/management/enablement",
        ScriptedResponse::ok_json(json!({"reposEnablementStatus": null})),
    );
    assert!(
        cert_client
            .project_advsec_enablement("Core", deadline)
            .await
            .unwrap()
            .is_empty()
    );
    fake.set_path(
        "/northwind/Core/_apis/management/repositories/r1/enablement",
        ScriptedResponse::ok_json(json!({
            "repositoryId": "r1",
            "codeSecurityFeatures": {"codeSecurityEnabled": true},
            "secretProtectionFeatures": {"secretProtectionEnabled": true, "blockPushes": true}
        })),
    );
    let repo_en = cert_client
        .repo_advsec_enablement("Core", "r1", deadline)
        .await
        .unwrap();
    assert_eq!(repo_en.code_security_enabled, Some(true));
    assert_eq!(repo_en.block_pushes, Some(true));

    // AdvSec secret alerts strip secret fields
    fake.enqueue_path(
        "/northwind/Core/_apis/alert/repositories/r1/alerts",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "alertId": 77,
                "alertType": "secret",
                "severity": "critical",
                "state": "active",
                "firstSeenDate": "2026-12-01T00:00:00Z",
                "truncatedSecret": "ghp_SHOULD_NEVER_BE_KEPT",
                "secret": "RAW_SECRET_SHOULD_NEVER_BE_KEPT",
                "validityDetails": {"validityStatus": "active"}
            }]
        })),
    );
    let alerts = mi_client
        .advsec_alerts("Core", "r1", AdvSecAlertType::Secret, deadline)
        .await
        .unwrap();
    assert!(
        !serde_json::to_string(&alerts)
            .unwrap()
            .contains("SHOULD_NEVER_BE_KEPT")
    );

    // 5. PCA expansion: strict org-scoped vsts match, aadsp. service principal resolution,
    //    ambiguity detection, and 403 error propagation (325-24, 325-25)!
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({
            "value": [
                // Spoofed AAD group with PCA display name -> MUST BE IGNORED
                {"descriptor": "aadgp.fake", "displayName": "Project Collection Administrators", "principalName": "[northwind]\\Project Collection Administrators", "origin": "aad"},
                // Another org's PCA group -> MUST BE IGNORED
                {"descriptor": "vssgp.other", "principalName": "[otherorg]\\Project Collection Administrators", "origin": "vsts"},
                // Canonical org PCA group
                {"descriptor": "vssgp.pca", "principalName": "[northwind]\\Project Collection Administrators", "origin": "vsts"},
                {"descriptor": "aadgp.secops", "displayName": "Entra SecOps", "origin": "aad"}
            ]
        })),
    );
    fake.set_path(
        "/northwind/_apis/graph/memberships/vssgp.pca",
        ScriptedResponse::ok_json(json!({
            "value": [
                {"memberDescriptor": "aad.alice", "containerDescriptor": "vssgp.pca"},
                {"memberDescriptor": "aadsp.deployer", "containerDescriptor": "vssgp.pca"},
                {"memberDescriptor": "aadgp.secops", "containerDescriptor": "vssgp.pca"}
            ]
        })),
    );
    fake.set_path(
        "/northwind/_apis/graph/users/aad.alice",
        ScriptedResponse::ok_json(json!({
            "descriptor": "aad.alice",
            "principalName": "alice@northwind.example",
            "mailAddress": "alice@northwind.example"
        })),
    );
    fake.set_path(
        "/northwind/_apis/graph/serviceprincipals/aadsp.deployer",
        ScriptedResponse::ok_json(json!({
            "descriptor": "aadsp.deployer",
            "applicationId": TEST_CLIENT_ID,
            "principalName": "ci-deployer",
            "origin": "aad",
            "originId": CAROL_GUID,
            "subjectKind": "servicePrincipal"
        })),
    );
    let exp = mi_client.expand_collection_admins(deadline).await.unwrap();
    assert!(!exp.pca_ambiguous);
    assert_eq!(exp.pca_group_descriptor.as_deref(), Some("vssgp.pca"));
    assert_eq!(exp.members.len(), 2);
    assert!(
        exp.members.iter().any(|m| m.descriptor == "aadsp.deployer"
            && m.application_id.as_deref() == Some(TEST_CLIENT_ID))
    );
    assert_eq!(exp.unexpanded_groups.len(), 1);

    // HTTP 403 from graph_user / graph_service_principal / graph_memberships propagates (325-24)!
    fake.enqueue_path(
        "/northwind/_apis/graph/serviceprincipals/aadsp.deployer",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        mi_client.expand_collection_admins(deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_GRAPH
    ));

    fake.enqueue_path(
        "/northwind/_apis/graph/memberships/vssgp.pca",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        mi_client.expand_collection_admins(deadline).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_GRAPH
    ));

    // Multiple matching vsts PCA groups -> pca_ambiguous = true (fail closed)
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({
            "value": [
                {"descriptor": "vssgp.pca1", "principalName": "[northwind]\\Project Collection Administrators", "origin": "vsts"},
                {"descriptor": "vssgp.pca2", "principalName": "[NORTHWIND]\\Project Collection Administrators", "origin": "vsts"}
            ]
        })),
    );
    let ambig_exp = mi_client.expand_collection_admins(deadline).await.unwrap();
    assert!(ambig_exp.pca_ambiguous);
    assert!(ambig_exp.pca_group_descriptor.is_none());
}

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
}

fn readdress_ado_bundle(bundle: &mut Bundle, check_prefix: &str) {
    let mut canonical = bundle.record.clone();
    canonical.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&canonical).unwrap());
    bundle.check_id = format!("{check_prefix}-{digest:x}");
}

#[tokio::test]
async fn projects_list_and_rules_require_only_vso_project_not_vso_profile() {
    assert!(ALL_READ_ONLY_SCOPES.contains(&SCOPE_PROJECT));
    assert!(!ALL_READ_ONLY_SCOPES.contains(&"vso.profile"));

    assert!(
        SCOPE_PURPOSES
            .iter()
            .any(|(scope, _)| *scope == SCOPE_PROJECT)
    );
    assert!(
        !SCOPE_PURPOSES
            .iter()
            .any(|(scope, purpose)| *scope == "vso.profile" || purpose.contains("vso.profile"))
    );
    assert_eq!(SCOPE_PROJECTS_READ, SCOPE_PROJECT);
    assert!(!SCOPE_PROJECTS_READ.contains("vso.profile"));

    assert_eq!(PUBLIC_PROJECTS_APPROVED.permissions, &[SCOPE_PROJECT]);
    assert_eq!(
        IN_SCOPE_REPOSITORIES_COVERED.permissions,
        &[SCOPE_PROJECT, SCOPE_CODE]
    );
    for rule in RULES {
        assert!(!rule.permissions.contains(&"vso.profile"));
    }

    let fake = FakeAdo::start().await;
    let client = fake.client(ORG).await;
    let deadline = test_deadline();
    fake.enqueue_path(
        "/northwind/_apis/projects",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    match client.projects(deadline).await.unwrap_err() {
        SourceError::MissingPermission { scope, detail } => {
            assert_eq!(scope, SCOPE_PROJECT);
            assert!(!scope.contains("vso.profile"));
            assert!(!detail.contains("vso.profile"));
        }
        other => panic!("expected MissingPermission, got {other:?}"),
    }

    let now = fixed_time();
    let pub_check = rules::public_project_check(
        Target {
            id: "proj-core".to_owned(),
            name: "Core".to_owned(),
        },
        &JudgedProjectVisibility {
            project_id: "proj-core".to_owned(),
            project_name: "Core".to_owned(),
            visibility: Some("private".to_owned()),
        },
        &Settings::defaults(rules::PUBLIC_PROJECTS_PARAMS.parameters),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pub_check, Outcome::Passed);
    let pub_bundle = portable::export(WORKSPACE, &pub_check).unwrap();
    assert_eq!(
        pub_bundle.record["rule"]["permissions"],
        json!(["vso.project"])
    );

    let mut legacy_pub = pub_bundle;
    legacy_pub.record["rule"]["permissions"] = json!(["vso.project", "vso.profile"]);
    readdress_ado_bundle(&mut legacy_pub, PUBLIC_PROJECTS_APPROVED.check_prefix);
    assert!(legacy_pub.replay_judged(RULES, &JUDGES).is_err());
    let replayed_pub = legacy_pub
        .replay_judged(RULES.into_iter().chain(LEGACY_PERMISSION_RULES), &JUDGES)
        .expect("historical @1 ado-public-projects-approved bundle with vso.profile must replay");
    assert_eq!(replayed_pub.outcome, Outcome::Passed);

    let repo_check = rules::repos_covered_check(
        WORKSPACE,
        Target {
            id: ORG.to_owned(),
            name: ORG.to_owned(),
        },
        &JudgedRepoCoverage {
            listing_complete: true,
            total_listed: 1,
            selected_count: 1,
            out_of_scope_count: 0,
            missing_selected_count: 0,
            undecided_count: 0,
            disabled_selected_count: 0,
            in_maintenance_selected_count: 0,
            no_production_branch_count: 0,
        },
        &RepoCoverageDetails::default(),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&repo_check, Outcome::Passed);
    let repo_bundle = portable::export(WORKSPACE, &repo_check).unwrap();
    assert_eq!(
        repo_bundle.record["rule"]["permissions"],
        json!(["vso.project", "vso.code"])
    );

    let mut legacy_repo = repo_bundle;
    legacy_repo.record["rule"]["permissions"] = json!(["vso.project", "vso.profile", "vso.code"]);
    readdress_ado_bundle(&mut legacy_repo, IN_SCOPE_REPOSITORIES_COVERED.check_prefix);
    assert!(legacy_repo.replay_judged(RULES, &JUDGES).is_err());
    let replayed_repo = legacy_repo
        .replay_judged(RULES.into_iter().chain(LEGACY_PERMISSION_RULES), &JUDGES)
        .expect(
            "historical @1 ado-in-scope-repositories-covered bundle with vso.profile must replay",
        );
    assert_eq!(replayed_repo.outcome, Outcome::Passed);
}

#[test]
fn auditing_remediation_names_security_policies_log_audit_events() {
    let entry = CATALOG
        .iter()
        .find(|entry| entry.rule.id == AUDITING_ON.id)
        .expect("ado-auditing-on catalog entry");
    assert!(
        entry
            .how_to_fix
            .contains("Organization settings > Security > Policies")
    );
    assert!(entry.how_to_fix.contains("Log Audit Events"));
    assert!(
        entry
            .how_to_fix
            .contains("Organization settings > Permissions")
    );
    assert!(entry.how_to_fix.contains("View audit log"));
    assert!(
        !entry
            .how_to_fix
            .contains("Organisation Settings > Auditing")
    );
}

#[test]
fn advsec_vulns_caveat_distinguishes_enablement_from_scan_execution() {
    let now = fixed_time();
    let settings = Settings::defaults(rules::ADVSEC_VULNS_PARAMS.parameters)
        .with(
            rules::PARAM_ADVSEC_CRITICAL_DAYS.key,
            ParamValue::Days { days: 7 },
        )
        .with(
            rules::PARAM_ADVSEC_HIGH_DAYS.key,
            ParamValue::Days { days: 30 },
        );

    for enabled in [Some(false), None] {
        let (outcome, _) = rules::evaluate_advsec_vulns(
            &JudgedAdvSecVulns {
                read_status: AdvSecReadStatus::Read,
                code_security_enabled: enabled,
                listing_complete: true,
                critical: AlertGroupSummary::default(),
                high: AlertGroupSummary::default(),
            },
            &settings,
            now,
        )
        .unwrap();
        assert_eq!(outcome, Outcome::InsufficientEvidence);
    }

    let overdue = AdvSecAlert {
        alert_id: 42,
        alert_type: "code".to_owned(),
        severity: "critical".to_owned(),
        state: "active".to_owned(),
        first_seen_date: Some(now - Duration::days(10)),
        last_seen_date: Some(now),
        title: Some("Overdue code alert".to_owned()),
        validity_status: None,
    };
    let (fail_outcome, _) = rules::evaluate_advsec_vulns(
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical: AlertGroupSummary::from_alerts(std::slice::from_ref(&overdue)),
            high: AlertGroupSummary::default(),
        },
        &settings,
        now,
    )
    .unwrap();
    assert_eq!(fail_outcome, Outcome::Failed);

    let (pass_outcome, pass_detail) = rules::evaluate_advsec_vulns(
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical: AlertGroupSummary::default(),
            high: AlertGroupSummary::default(),
        },
        &settings,
        now,
    )
    .unwrap();
    assert_eq!(pass_outcome, Outcome::Passed);
    assert!(pass_detail.contains("codeSecurityEnabled"));
    assert!(pass_detail.contains("CodeQL"));
    assert!(pass_detail.contains("onlyDefaultBranch"));

    assert!(
        ADVSEC_CRITICAL_HIGH_WITHIN_SLA
            .statement
            .contains("codeSecurityEnabled")
    );
    assert!(ADVSEC_CRITICAL_HIGH_WITHIN_SLA.statement.contains("CodeQL"));
    assert!(
        ADVSEC_CRITICAL_HIGH_WITHIN_SLA
            .statement
            .contains("onlyDefaultBranch")
    );

    let entry = CATALOG
        .iter()
        .find(|entry| entry.rule.id == ADVSEC_CRITICAL_HIGH_WITHIN_SLA.id)
        .expect("ado-advsec-critical-high-within-sla catalog entry");
    let current = &entry.versions[0];
    assert!(current.checks.contains("codeSecurityEnabled"));
    assert!(current.checks.contains("CodeQL"));
    assert!(current.checks.contains("onlyDefaultBranch"));
    assert!(current.passes_when.contains("codeSecurityEnabled"));
    assert!(current.passes_when.contains("onlyDefaultBranch"));
}

#[test]
fn users_linked_parameter_and_catalog_scope_to_user_entitlements_only() {
    assert!(
        PARAM_APPROVED_SERVICE_IDENTITIES
            .description
            .contains("/_apis/userentitlements")
    );
    assert!(
        PARAM_APPROVED_SERVICE_IDENTITIES
            .description
            .contains("/_apis/serviceprincipalentitlements")
    );
    assert!(
        PARAM_APPROVED_SERVICE_IDENTITIES
            .description
            .contains("ado-collection-admins-approved")
    );
    assert!(
        !PARAM_APPROVED_SERVICE_IDENTITIES
            .description
            .contains("non-human service principals")
    );

    assert!(
        USERS_LINKED_TO_CURRENT_PEOPLE
            .statement
            .contains("/_apis/userentitlements")
    );
    assert!(
        USERS_LINKED_TO_CURRENT_PEOPLE
            .statement
            .contains("/_apis/serviceprincipalentitlements")
    );

    let entry = CATALOG
        .iter()
        .find(|entry| entry.rule.id == USERS_LINKED_TO_CURRENT_PEOPLE.id)
        .expect("ado-users-linked-to-current-people catalog entry");
    assert!(entry.resource_scope.contains("/_apis/userentitlements"));
    assert!(
        entry
            .resource_scope
            .contains("/_apis/serviceprincipalentitlements")
    );
    assert!(
        entry
            .resource_scope
            .contains("ado-collection-admins-approved")
    );
    let current = &entry.versions[0];
    assert!(current.checks.contains("/_apis/userentitlements"));
    assert!(
        current
            .checks
            .contains("/_apis/serviceprincipalentitlements")
    );
    assert!(current.checks.contains("ado-collection-admins-approved"));
}

// =============================================================================
// Rule 12 (IAN-503): azure-devops-auditing-and-stream-protection
// =============================================================================

fn stream_fixture(
    id: i64,
    display_name: Option<&str>,
    consumer_type: &str,
    status: &str,
    status_reason: Option<&str>,
) -> AuditStream {
    AuditStream {
        id,
        display_name: display_name.map(str::to_owned),
        consumer_type: consumer_type.to_owned(),
        status: status.to_owned(),
        status_reason: status_reason.map(str::to_owned),
        updated_time: Some(fixed_time()),
    }
}

#[test]
fn auditing_and_streams_rule_evaluates_all_scenarios_and_replays_offline() {
    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let default_settings = Settings::defaults(auditing_streams::PARAMETERS.parameters);

    // 1. Auditing on + active enabled stream -> Passed (mentions 90-day expiry and downstream immutability).
    let enabled_splunk = stream_fixture(10, Some("Corp SIEM"), "Splunk", "enabled", None);
    let disabled_by_system = stream_fixture(
        11,
        Some("Old Monitor"),
        "AzureMonitorLogs",
        "disabledBySystem",
        Some("Repeated delivery timeouts"),
    );
    let pass_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        true,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[enabled_splunk.clone(), disabled_by_system.clone()],
    );
    let (pass_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &pass_judged,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass_check, Outcome::Passed);
    let pass_summary = &pass_check.observations()[0].detail;
    assert!(pass_summary.contains("90-day"), "{pass_summary}");
    assert!(
        pass_summary.contains("verified at the destination"),
        "{pass_summary}"
    );
    assert!(
        pass_summary.contains("automatically disabled"),
        "{pass_summary}"
    );

    // 2. Auditing disabled (API reported) -> Failed with plain reason.
    let disabled_api_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Disabled,
        0,
        false,
        None,
        Some("Azure DevOps reported auditing disabled".to_owned()),
        AuditStreamsReadStatus::NotQueried,
        None,
        &[],
    );
    let (disabled_api_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &disabled_api_judged,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&disabled_api_check, Outcome::Failed);
    assert!(
        disabled_api_check.observations()[0]
            .detail
            .contains("turned off")
    );

    // 3. Auditing confirmed off by operator -> Failed with plain reason.
    let confirmed_off_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Disabled,
        0,
        false,
        Some("off".to_owned()),
        Some("operator confirmed off".to_owned()),
        AuditStreamsReadStatus::NotQueried,
        None,
        &[],
    );
    let (confirmed_off_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &confirmed_off_judged,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&confirmed_off_check, Outcome::Failed);

    // 4. Auditing on + zero configured streams -> Failed with plain reason.
    let zero_streams_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[],
    );
    let (zero_streams_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &zero_streams_judged,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&zero_streams_check, Outcome::Failed);
    assert!(
        zero_streams_check.observations()[0]
            .detail
            .contains("no Audit Stream is configured")
    );

    // 5. Auditing on + only disabledBySystem / disabledByUser / deleted streams -> Failed.
    let only_system_disabled = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[
            disabled_by_system.clone(),
            stream_fixture(12, Some("Paused"), "Splunk", "disabledByUser", None),
            stream_fixture(13, Some("Removed"), "EventGrid", "deleted", None),
        ],
    );
    let (sys_disabled_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &only_system_disabled,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sys_disabled_check, Outcome::Failed);
    assert!(
        sys_disabled_check.observations()[0]
            .detail
            .contains("automatically disabled by Azure DevOps"),
        "{}",
        sys_disabled_check.observations()[0].detail
    );

    // 6. Auditing on + only backfilling / unknown stream -> InsufficientEvidence.
    let backfilling_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[stream_fixture(
            14,
            Some("New SIEM"),
            "EventGrid",
            "backfilling",
            None,
        )],
    );
    let (backfilling_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &backfilling_judged,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&backfilling_check, Outcome::InsufficientEvidence);

    // 7. required_consumer_types matching, alias normalization (AzureEventGrid -> EventGrid),
    //    missing required type -> Failed, and non-final required type -> InsufficientEvidence.
    let require_splunk = default_settings.clone().with(
        auditing_streams::PARAM_REQUIRED_CONSUMER_TYPES.key,
        ParamValue::Names {
            names: vec!["Splunk".to_owned()],
        },
    );
    let (req_pass, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &pass_judged,
        &require_splunk,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&req_pass, Outcome::Passed);

    let require_event_grid = default_settings.clone().with(
        auditing_streams::PARAM_REQUIRED_CONSUMER_TYPES.key,
        ParamValue::Names {
            names: vec!["EventGrid".to_owned()],
        },
    );
    let (req_fail, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &pass_judged,
        &require_event_grid,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&req_fail, Outcome::Failed);
    assert!(req_fail.observations()[0].detail.contains("EventGrid"));

    let eg_alias_judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[stream_fixture(
            20,
            Some("EG Alias"),
            "AzureEventGrid",
            "enabled",
            None,
        )],
    );
    let (eg_alias_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &eg_alias_judged,
        &require_event_grid,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&eg_alias_check, Outcome::Passed);

    let splunk_and_backfilling_eg = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[
            enabled_splunk.clone(),
            stream_fixture(21, Some("Warming EG"), "EventGrid", "backfilling", None),
        ],
    );
    let (eg_non_final_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &splunk_and_backfilling_eg,
        &require_event_grid,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&eg_non_final_check, Outcome::InsufficientEvidence);

    // 8. Empty audit log probe: with enabled stream -> InsufficientEvidence; with 0 streams -> Failed.
    let empty_with_stream = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Empty,
        0,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[enabled_splunk],
    );
    let (empty_stream_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &empty_with_stream,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&empty_stream_check, Outcome::InsufficientEvidence);

    let empty_no_stream = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Empty,
        0,
        false,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &[],
    );
    let (empty_no_stream_check, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &empty_no_stream,
        &default_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&empty_no_stream_check, Outcome::Failed);

    // 9. Missing permission & unavailable on probe or streams -> InsufficientEvidence.
    for (probe, streams_status, reason) in [
        (
            AuditingProbeStatus::MissingPermission,
            AuditStreamsReadStatus::NotQueried,
            CoverageReason::MissingPermission,
        ),
        (
            AuditingProbeStatus::Unavailable,
            AuditStreamsReadStatus::NotQueried,
            CoverageReason::SourceUnavailable,
        ),
        (
            AuditingProbeStatus::Enabled,
            AuditStreamsReadStatus::MissingPermission,
            CoverageReason::MissingPermission,
        ),
        (
            AuditingProbeStatus::Enabled,
            AuditStreamsReadStatus::Unavailable,
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let j = JudgedAuditingStreams::from_observed(
            ORG.to_owned(),
            probe,
            usize::from(probe == AuditingProbeStatus::Enabled),
            false,
            None,
            Some("grant vso.auditlog and View audit log".to_owned()),
            streams_status,
            Some("grant vso.auditlog and View audit log".to_owned()),
            &[],
        );
        let (chk, _) = auditing_streams::auditing_and_streams_check(
            WORKSPACE,
            target.clone(),
            &j,
            &default_settings,
            Coverage::interrupted(false, reason),
            now,
            now,
        );
        assert_portable_replay(&chk, Outcome::InsufficientEvidence);
    }

    // 10. Tampered JudgedAuditingStreams counts are refused by consistent() and offline JUDGE.
    let mut tampered = pass_judged.clone();
    tampered.enabled_streams = 99;
    assert!(!tampered.consistent());
    assert!(
        auditing_streams::evaluate_auditing_and_streams(&tampered, &default_settings).is_none()
    );
    let tampered_json = serde_json::to_value(&tampered).unwrap();
    let replayed = (auditing_streams::JUDGE.judge)(&crate::connector_contract::portable::Judged {
        settings: default_settings.clone(),
        judged: &tampered_json,
        finished_at: now,
    });
    assert!(
        replayed.is_none(),
        "tampered judged payload must not replay"
    );
}

#[test]
fn auditing_and_streams_large_stream_list_fits_64kib_and_replays_identically() {
    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let mut streams = Vec::new();
    for idx in 1..=500i64 {
        let (ct, status, reason) = match idx % 3 {
            0 => ("Splunk", "enabled", None),
            1 => (
                "AzureMonitorLogs",
                "disabledBySystem",
                Some("Repeated HTTP 503 delivery failure while exporting audit events"),
            ),
            _ => (
                "EventGrid",
                "disabledByUser",
                Some("Paused during rotation"),
            ),
        };
        streams.push(stream_fixture(
            idx,
            Some(&format!(
                "Audit stream #{idx} exporting organisation security events to external store"
            )),
            ct,
            status,
            reason,
        ));
    }
    let judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        true,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &streams,
    );
    let require_splunk = Settings::defaults(auditing_streams::PARAMETERS.parameters).with(
        auditing_streams::PARAM_REQUIRED_CONSUMER_TYPES.key,
        ParamValue::Names {
            names: vec!["Splunk".to_owned()],
        },
    );
    let (check_pass, fitted_pass) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target.clone(),
        &judged,
        &require_splunk,
        Coverage::complete(),
        now,
        now,
    );
    assert!(fitted_pass.consistent());
    assert!(
        fitted_pass.streams.len() < 500,
        "Phase 2 trimming must bound judged.streams within 64 KiB"
    );
    assert_portable_replay(&check_pass, Outcome::Passed);

    // Even after Phase 2 trimming, requiring EventGrid (only disabledByUser) still fails offline.
    let require_event_grid = Settings::defaults(auditing_streams::PARAMETERS.parameters).with(
        auditing_streams::PARAM_REQUIRED_CONSUMER_TYPES.key,
        ParamValue::Names {
            names: vec!["EventGrid".to_owned()],
        },
    );
    let (check_fail, fitted_fail) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target,
        &judged,
        &require_event_grid,
        Coverage::complete(),
        now,
        now,
    );
    assert!(fitted_fail.consistent());
    assert_portable_replay(&check_fail, Outcome::Failed);
}

#[tokio::test]
async fn ado_client_audit_log_probe_and_audit_streams_parse_and_strip_secrets() {
    let fake = FakeAdo::start().await;
    let client = fake.client(ORG).await;
    let deadline = test_deadline();
    let now = fixed_time();
    let start = now - Duration::days(90);

    // 1. audit_log_sample sends batchSize=1 & api-version=7.1-preview.1 (validated by FakeAdo),
    //    accepts direct and value-wrapped payloads, and never stores raw audit event bodies.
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
        .audit_log_sample(start, now, deadline)
        .await
        .expect("direct auditlog sample parses");
    assert_eq!(sample.entry_count, 1);
    assert!(sample.has_more);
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
        .audit_log_sample(start, now, deadline)
        .await
        .expect("value-wrapped auditlog sample parses");
    assert_eq!(wrapped.entry_count, 1);
    assert!(!wrapped.has_more);

    // Empty object `{}` without expected fields is rejected as InvalidResponse.
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({})),
    );
    assert!(matches!(
        client.audit_log_sample(start, now, deadline).await,
        Err(SourceError::InvalidResponse { .. })
    ));

    // Explicit auditing-disabled bodies on 400 / 403 / 404 -> SourceError::AuditingDisabled.
    for (status, body) in [
        (
            StatusCode::BAD_REQUEST,
            json!({"message": "Auditing is disabled for this organization."}),
        ),
        (
            StatusCode::FORBIDDEN,
            json!({"typeKey": "AuditingDisabledException", "message": "Log Audit Events is turned off"}),
        ),
        (
            StatusCode::NOT_FOUND,
            json!({"message": "Audit log is disabled for this organization"}),
        ),
    ] {
        fake.enqueue_path(
            "/northwind/_apis/audit/auditlog",
            ScriptedResponse::status_json(status, body),
        );
        assert_eq!(
            client
                .audit_log_sample(start, now, deadline)
                .await
                .unwrap_err(),
            SourceError::AuditingDisabled,
            "expected AuditingDisabled for status {status}"
        );
    }

    // Generic 403 -> MissingPermission, generic 404 -> AuditingUnavailable, 401 -> Authentication.
    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({"message": "Access denied"})),
    );
    assert!(matches!(
        client.audit_log_sample(start, now, deadline).await,
        Err(SourceError::MissingPermission { .. })
    ));

    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::NOT_FOUND, json!({"message": "Not found"})),
    );
    assert_eq!(
        client
            .audit_log_sample(start, now, deadline)
            .await
            .unwrap_err(),
        SourceError::AuditingUnavailable
    );

    fake.enqueue_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    assert_eq!(
        client
            .audit_log_sample(start, now, deadline)
            .await
            .unwrap_err(),
        SourceError::Authentication
    );

    // 2. audit_streams: collection envelope + bare array + integer ordinals + /Date(...)/ +
    //    multi-line statusReason sanitization + strict consumerInputs secret stripping.
    let splunk_token = "hec-secret-token-should-never-survive-001";
    let monitor_key = "azure-monitor-shared-key-never-survive-002";
    let eg_key = "event-grid-access-key-never-survive-003";
    fake.enqueue_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({
            "count": 3,
            "value": [
                {
                    "id": 3,
                    "displayName": "Splunk\tHEC",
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
    assert_eq!(streams[2].display_name.as_deref(), Some("Splunk HEC"));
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

    // Assert destination secrets never appear anywhere in parsed models or serialized judged/check.
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let judged = JudgedAuditingStreams::from_observed(
        ORG.to_owned(),
        AuditingProbeStatus::Enabled,
        1,
        true,
        None,
        None,
        AuditStreamsReadStatus::Read,
        None,
        &streams,
    );
    let (chk, _) = auditing_streams::auditing_and_streams_check(
        WORKSPACE,
        target,
        &judged,
        &Settings::defaults(auditing_streams::PARAMETERS.parameters),
        Coverage::complete(),
        now,
        now,
    );
    let serialized = format!(
        "{:?} {} {}",
        streams,
        serde_json::to_string(&judged).unwrap(),
        serde_json::to_string(&portable::export(WORKSPACE, &chk).unwrap()).unwrap()
    );
    for secret in [splunk_token, monitor_key, eg_key, "consumerInputs"] {
        assert!(
            !serialized.contains(secret),
            "destination secret or consumerInputs leaked: {secret}"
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
}
