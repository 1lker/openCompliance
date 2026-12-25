//! Comprehensive unit tests for the Bitbucket Cloud connector (IAN-217).

use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::PermissionsExt,
    process::Command,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TokenSeal,
    client::{ApiToken, validate_api_base_url},
    constants::{API_ORIGIN, TOKEN_FILE_ENV, WORKSPACE_ENV, valid_workspace_slug},
    fixture_seal,
    rules::{
        APPROVED_SERVICE_ACCOUNTS, APPROVED_WORKSPACE_ADMINS, JUDGES, PARAMETERS, RULES,
        ReplayError, merged_pr,
    },
    schedule::{ObservationContext, budget, observe},
    test_support::{
        FakeBitbucket, MISSING_BRANCH, Page, TEST_ACCOUNT_EMAIL, TEST_BB_WORKSPACE, TEST_TOKEN,
        TEST_WORKSPACE_ID, USER_ANA_UUID, USER_BOT_UUID, northwind_hr_roster,
        northwind_manual_evidence, northwind_settings, northwind_stored_repositories,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, Outcome, health::HealthState, portable},
    hr_roster, secret_file,
    server_secret::EncryptionSecret,
    test_settings::{Settings, Value as SettingValue},
};

fn base_context(now: DateTime<Utc>) -> ObservationContext {
    ObservationContext {
        workspace_id: TEST_WORKSPACE_ID.to_owned(),
        bb_workspace: TEST_BB_WORKSPACE.to_owned(),
        stored_repositories: northwind_stored_repositories(),
        pr_checkpoints: BTreeMap::new(),
        open_emergency_prs: BTreeMap::new(),
        retrospective_approvals: Vec::new(),
        manual_evidence: northwind_manual_evidence(now.date_naive(), now),
        hr_roster: hr_roster::Latest::One(northwind_hr_roster(now)),
        settings: northwind_settings(),
    }
}

fn find_checks<'a>(results: &'a [CheckResult], rule_id: &str) -> Vec<&'a CheckResult> {
    results
        .iter()
        .filter(|result| result.collection().rule.id == rule_id)
        .collect()
}

fn assert_portable_replays(results: &[CheckResult]) {
    for result in results {
        assert!(
            portable::fits(TEST_WORKSPACE_ID, result),
            "result for {} exceeded portable 64 KiB budget",
            result.collection().rule.id
        );
        let bundle = portable::export(TEST_WORKSPACE_ID, result).unwrap();
        let encoded = serde_json::to_vec(&bundle).unwrap();
        let digest = format!("sha256:{}", crate::evidence_store::sha256(&encoded));
        let verified = portable::verify_judged(encoded.as_slice(), &digest, RULES, &JUDGES)
            .unwrap_or_else(|err| {
                panic!(
                    "portable::verify_judged failed for {} ({} bytes): {err}",
                    result.collection().rule.id,
                    encoded.len()
                )
            });
        assert_eq!(
            verified.outcome,
            result.outcome(),
            "portable replay mismatch for {}",
            result.collection().rule.id
        );
    }
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

// ============================================================================
// 1. Full Northwind passing baseline, zero writes, offline replay & tampering
// ============================================================================

#[tokio::test]
async fn northwind_all_nine_critical_tests_pass_and_replay_offline() {
    let fake = FakeBitbucket::start().await;
    fake.require_basic_email(TEST_ACCOUNT_EMAIL);
    let now = Utc::now();
    let context = base_context(now);

    let collected = observe(
        &fake.client(),
        Some(&fake.token()),
        Some(TEST_ACCOUNT_EMAIL),
        context,
        Instant::now() + budget(),
    )
    .await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(fake.methods().iter().all(|method| method == "GET"));

    // Verify pagelen=50 on PR list and PR activity endpoints (325-8), and state="MERGED" +
    // destination.branch.name="main" placed inside BBQL `q` without a separate `state=` query
    // parameter (325-46, 325-55).
    let reqs = fake.requests();
    assert!(
        reqs.iter().any(|r| {
            r.contains("/pullrequests?pagelen=50&q=")
                && !r.contains("state=MERGED")
                && r.contains("state%3D%22MERGED%22")
                && r.contains("destination.branch.name%3D%22main%22")
                // An update made meanwhile neither reorders the pages nor drops a row from them.
                && r.contains("&sort=created_on")
                && !r.contains("updated_on+%3C")
        }),
        "expected BBQL state=\"MERGED\" and destination.branch.name=\"main\" inside q: {reqs:?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("/pullrequests/101/activity?pagelen=50"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.contains("/members?pagelen=100&q=user.email"))
    );

    // Every single one of the 9 critical rules is represented and passes.
    for rule in RULES {
        let matching = find_checks(&collected.evaluated.results, rule.id);
        assert!(
            !matching.is_empty(),
            "expected at least one check result for {}",
            rule.id
        );
        for check in matching {
            assert_eq!(
                check.outcome(),
                Outcome::Passed,
                "expected Passed for {} (target {}): {}",
                rule.id,
                check.collection().target.name,
                check.description()
            );
        }
    }

    // PR #101 receipt records all required fields.
    assert_eq!(collected.evaluated.receipt.pull_request_receipts.len(), 1);
    let pr = &collected.evaluated.receipt.pull_request_receipts[0];
    assert_eq!(pr.pull_request_id, 101);
    assert_eq!(pr.title_as_read, "Add invoice pagination");
    assert_eq!(pr.destination_branch.as_deref(), Some("main"));
    assert_eq!(pr.merge_commit.as_deref(), Some("999999999999"));
    assert!(pr.merge_time.is_some());
    assert!(pr.participants_complete);
    assert!(pr.activity_complete);
    assert_eq!(pr.outcome, Outcome::Passed);

    // Offline replay succeeds for both RunReceipt and every portable Bundle.
    let verifications = collected.evaluated.receipt.replay().unwrap();
    assert_eq!(verifications.len(), collected.evaluated.results.len());
    assert_portable_replays(&collected.evaluated.results);

    // Nothing merged only passes for a branch that exists.
    for (branch, outcome) in [
        ("release", Outcome::Passed),
        (MISSING_BRANCH, Outcome::InsufficientEvidence),
    ] {
        let mut context = base_context(now);
        for repo in &mut context.stored_repositories {
            repo.production_branch = Some(branch.to_owned());
        }
        let collected = observe(
            &fake.client(),
            Some(&fake.token()),
            Some(TEST_ACCOUNT_EMAIL),
            context,
            Instant::now() + budget(),
        )
        .await;
        let checks = find_checks(&collected.evaluated.results, merged_pr::RULE.id);
        assert!(!checks.is_empty());
        assert!(checks.iter().all(|check| check.outcome() == outcome));
        assert_eq!(collected.health.state, HealthState::Verified);
        assert_portable_replays(&collected.evaluated.results);
    }

    // An unknown member must keep the entire failure out of a scoped exception.
    let mut permissions =
        [USER_ANA_UUID, USER_BOT_UUID].map(|uuid| super::client::RepositoryPermission {
            user_uuid: uuid.to_owned(),
            display_name: None,
            has_2fa_enabled: Some(false),
            repository_full_name: None,
            permission: None,
        });
    let evaluate = |permissions: &[super::client::RepositoryPermission]| {
        super::rules::workspace::evaluate_members_2fa(
            TEST_WORKSPACE_ID,
            TEST_BB_WORKSPACE,
            TEST_BB_WORKSPACE,
            &[],
            None,
            permissions,
            None,
            now,
            now,
        )
    };
    let failed = evaluate(&permissions);
    assert_eq!(
        failed
            .failing_resources()
            .iter()
            .map(|item| item.id.clone())
            .collect::<Vec<_>>(),
        [
            format!("member/{USER_ANA_UUID}"),
            format!("member/{USER_BOT_UUID}")
        ]
    );
    assert_portable_replays(&[failed]);
    permissions[1].has_2fa_enabled = None;
    let mixed = evaluate(&permissions);
    assert_eq!(mixed.outcome(), Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());

    // A workspace without any member or administrator left them out: that is not a pass.
    fake.set_members(TEST_BB_WORKSPACE, vec![]);
    for listing in ["permissions", "permissions/repositories"] {
        fake.set(
            &format!("/2.0/workspaces/{TEST_BB_WORKSPACE}/{listing}?pagelen=100"),
            Page::ok(json!({ "values": [] })),
        );
    }
    let empty = observe(
        &fake.client(),
        Some(&fake.token()),
        Some(TEST_ACCOUNT_EMAIL),
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    for rule in [
        "bitbucket-members-2fa",
        "bitbucket-workspace-admins-approved",
    ] {
        for check in find_checks(&empty.evaluated.results, rule) {
            assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule}");
        }
    }

    // A repository deleted between the pages lowers the size and moves another one, never read,
    // onto the first page.
    let repositories = format!("/2.0/repositories/{TEST_BB_WORKSPACE}?pagelen=100");
    let second = format!("{repositories}&page=2");
    let row = json!({ "uuid": "{r-1}", "slug": "one", "full_name": "northwind/one" });
    fake.set(
        &repositories,
        Page::ok(json!({ "values": [row], "size": 2 })).then(&second),
    );
    fake.set(&second, Page::ok(json!({ "values": [], "size": 1 })));
    let shrunk = fake
        .client()
        .repositories(
            &fake.token(),
            Some(TEST_ACCOUNT_EMAIL),
            TEST_BB_WORKSPACE,
            Instant::now() + budget(),
        )
        .await;
    assert_eq!(shrunk.items.len(), 1);
    assert_eq!(
        shrunk.failure.map(|failure| failure.error),
        Some(super::client::SourceError::PaginationGap)
    );

    // Mutating the receipt outcome breaks offline replay.
    let mut tampered = collected.evaluated.receipt.clone();
    tampered.outcomes[0].outcome = Outcome::Failed;
    assert_eq!(tampered.replay(), Err(ReplayError::OutcomeMismatch));

    // Mutating a portable bundle's recorded JSON breaks replay.
    let mut bundle = portable::export(TEST_WORKSPACE_ID, &collected.evaluated.results[0]).unwrap();
    bundle.record["outcome"] = json!("failed");
    assert!(bundle.replay_judged(RULES, &JUDGES).is_err());
}

// ============================================================================
// 2. All acceptance cases for `bitbucket-merged-pr-approved` + per-repo aggregation
// ============================================================================

// ============================================================================
// 3. Three manual evidence tests (pass, fail, insufficient + replay)
// ============================================================================

// ============================================================================
// 4. Automated workspace, admin, HR linkage, visibility, and coverage rules
// ============================================================================

// ============================================================================
// 5. Provider error classification, short-circuit, dual scopes & string detail
// ============================================================================

// ============================================================================
// 6. Portable 64 KiB MAX_BYTES stress test across all 9 rules (325-14)
// ============================================================================

// ============================================================================
// 7. Config::load_with secret-file validation & zeroization (325-1)
// ============================================================================

#[test]
fn config_load_enforces_regular_token_file_encryption_secret_and_deployment_mode() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("bb-token");
    fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();
    let policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let enc = || Ok(Some(EncryptionSecret::from_bytes(&[9; 32])));
    let no_enc = || Ok(None);

    let lookup = |entries: &[(&str, &str)]| {
        let owned: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| {
            owned
                .iter()
                .find_map(|(k, v)| (k == key).then(|| v.clone()))
        }
    };

    // Unconfigured -> Ok(None)
    assert!(
        Config::load_with(&policy, true, &lookup(&[]), enc)
            .unwrap()
            .is_none()
    );

    // Valid config loads cleanly and preserves secure flag.
    let valid_entries = [
        (WORKSPACE_ENV, "ws-prod"),
        (TOKEN_FILE_ENV, token_path.to_str().unwrap()),
    ];
    let loaded = Config::load_with(&policy, true, &lookup(&valid_entries), enc)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.workspace(), "ws-prod");
    assert_eq!(loaded.token_file(), token_path.as_path());
    assert!(loaded.secure());

    // Missing encryption secret refused.
    assert!(Config::load_with(&policy, true, &lookup(&valid_entries), no_enc).is_err());

    // Public demo, approval example, and missing shared OIDC refused.
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    assert!(Config::load_with(&demo_policy, true, &lookup(&valid_entries), enc).is_err());
    let mut approval_policy =
        AccessPolicy::new("https://compliance.example", false, false).unwrap();
    approval_policy.approval_example = true;
    assert!(Config::load_with(&approval_policy, true, &lookup(&valid_entries), enc).is_err());
    assert!(Config::load_with(&policy, false, &lookup(&valid_entries), enc).is_err());

    // Missing file refused.
    let missing = dir.path().join("missing-token");
    let missing_entries = [
        (WORKSPACE_ENV, "ws-prod"),
        (TOKEN_FILE_ENV, missing.to_str().unwrap()),
    ];
    assert!(Config::load_with(&policy, true, &lookup(&missing_entries), enc).is_err());

    // Directory refused (non-regular file).
    let subdir = dir.path().join("subdir");
    fs::create_dir(&subdir).unwrap();
    let dir_entries = [
        (WORKSPACE_ENV, "ws-prod"),
        (TOKEN_FILE_ENV, subdir.to_str().unwrap()),
    ];
    assert!(Config::load_with(&policy, true, &lookup(&dir_entries), enc).is_err());

    // FIFO refused without blocking.
    let fifo = dir.path().join("token.fifo");
    if Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|s| s.success())
    {
        let fifo_entries = [
            (WORKSPACE_ENV, "ws-prod"),
            (TOKEN_FILE_ENV, fifo.to_str().unwrap()),
        ];
        assert!(Config::load_with(&policy, true, &lookup(&fifo_entries), enc).is_err());
    }

    // Oversized file refused.
    let big = dir.path().join("big-token");
    fs::write(
        &big,
        "a".repeat(usize::try_from(secret_file::MAX_CREDENTIAL_FILE_BYTES).unwrap() + 1),
    )
    .unwrap();
    let big_entries = [
        (WORKSPACE_ENV, "ws-prod"),
        (TOKEN_FILE_ENV, big.to_str().unwrap()),
    ];
    assert!(Config::load_with(&policy, true, &lookup(&big_entries), enc).is_err());

    // Unreadable file refused (when not running as UID 0).
    let unreadable = dir.path().join("unreadable-token");
    fs::write(&unreadable, TEST_TOKEN).unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let open_failed = fs::File::open(&unreadable).is_err();
    if open_failed {
        let unreadable_entries = [
            (WORKSPACE_ENV, "ws-prod"),
            (TOKEN_FILE_ENV, unreadable.to_str().unwrap()),
        ];
        assert!(Config::load_with(&policy, true, &lookup(&unreadable_entries), enc).is_err());
    }
    let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
}

// ============================================================================
// 8. Windowed PR checkpointing & open emergency PR retention (325-32)
// ============================================================================

// ============================================================================
// 9. Zero token / secret leaks across logs, Debug, receipts, checks & bundles
// ============================================================================

#[tokio::test]
async fn no_api_token_or_secret_leaks_in_logs_debug_receipts_or_exports() {
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeBitbucket::start().await;
    let token = fake.token();
    let seal = fixture_seal();
    let client = fake.client();

    assert!(!format!("{token:?}").contains(TEST_TOKEN));
    assert!(!format!("{seal:?}").contains(TEST_TOKEN));
    assert!(!format!("{client:?}").contains(TEST_TOKEN));

    let now = Utc::now();
    let collected = observe(
        &client,
        Some(&token),
        Some(TEST_ACCOUNT_EMAIL),
        base_context(now),
        Instant::now() + budget(),
    )
    .await;

    let receipt_json = serde_json::to_string(&collected.evaluated.receipt).unwrap();
    assert!(!receipt_json.contains(TEST_TOKEN));
    for result in &collected.evaluated.results {
        let bundle = portable::export(TEST_WORKSPACE_ID, result).unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        assert!(!bundle_json.contains(TEST_TOKEN));
    }
    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains(TEST_TOKEN));
}

// ============================================================================
// 10. TokenSeal, SSRF, workspace slug, parameter defaults/immutable IDs & math
// ============================================================================

#[test]
fn token_seal_ssrf_workspace_slug_and_parameter_invariants() {
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[42; 32]));
    let token = ApiToken::parse(TEST_TOKEN).unwrap();
    let sealed = seal.seal("ws-a", "northwind", &token).unwrap();
    assert_eq!(seal.open("ws-a", "northwind", &sealed), Some(token.clone()));
    assert_eq!(seal.open("ws-b", "northwind", &sealed), None);
    assert_eq!(seal.open("ws-a", "other-org", &sealed), None);

    // Production (secure=true) only accepts https://api.bitbucket.org.
    assert!(validate_api_base_url(None, true).is_some());
    assert!(validate_api_base_url(Some(API_ORIGIN), true).is_some());
    assert!(validate_api_base_url(Some("http://127.0.0.1:8080"), true).is_none());
    assert!(validate_api_base_url(Some("https://evil.example"), true).is_none());
    assert!(validate_api_base_url(Some("https://api.bitbucket.org/extra"), true).is_none());
    assert!(validate_api_base_url(Some("https://user@api.bitbucket.org"), true).is_none());

    // Local test mode (secure=false) permits loopback, still refuses third-party hosts.
    assert!(validate_api_base_url(Some("http://127.0.0.1:8080"), false).is_some());
    assert!(validate_api_base_url(Some("https://evil.example"), false).is_none());

    // Workspace slug validation (325-4).
    assert!(valid_workspace_slug("northwind"));
    assert!(valid_workspace_slug("north_wind-01"));
    assert!(valid_workspace_slug(
        "{99999999-9999-9999-9999-999999999999}"
    ));
    assert!(!valid_workspace_slug("../other"));
    assert!(!valid_workspace_slug("north.wind"));
    assert!(!valid_workspace_slug("NorthWind"));
    assert!(!valid_workspace_slug("north wind"));
    assert!(!valid_workspace_slug("north/wind"));

    // No Bitbucket parameter ships a silent default or preset (325-22).
    for group in PARAMETERS {
        let defaults = Settings::defaults(group.parameters);
        for param in group.parameters {
            assert!(
                param.default.is_none(),
                "parameter {} must have no silent default",
                param.key
            );
            assert!(
                defaults.get(param.key).is_some_and(|setting| matches!(
                    setting.state,
                    crate::test_settings::State::Unset
                )),
                "parameter {} default setting must start unset",
                param.key
            );
        }
    }

    // Immutable principal IDs only: display names with spaces are refused (325-31).
    assert!(APPROVED_WORKSPACE_ADMINS.accepts(&SettingValue::Names {
        names: vec![
            USER_ANA_UUID.to_owned(),
            "ana@northwind.example".to_owned(),
            "557058:12345678-9abc-def0-1234-56789abcdef0".to_owned(),
        ],
    }));
    assert!(!APPROVED_WORKSPACE_ADMINS.accepts(&SettingValue::Names {
        names: vec!["Ana Silva".to_owned()],
    }));
    assert!(!APPROVED_SERVICE_ACCOUNTS.accepts(&SettingValue::Names {
        names: vec!["Compliance Bot".to_owned()],
    }));

    // Parameter normalization trims, deduplicates, sorts, and lowercases immutable IDs.
    let normalized = APPROVED_WORKSPACE_ADMINS.normalized(SettingValue::Names {
        names: vec![
            "  ANA@NORTHWIND.EXAMPLE ".to_owned(),
            "ana@northwind.example".to_owned(),
            USER_BOT_UUID.to_owned(),
        ],
    });
    assert_eq!(
        normalized,
        SettingValue::Names {
            names: vec!["ana@northwind.example".to_owned(), USER_BOT_UUID.to_owned()]
        }
    );
}

// ============================================================================
// 11. Round-2 regression & behavior coverage (325-46, 325-48, 325-54, 325-55, 325-62, 325-63)
// ============================================================================
