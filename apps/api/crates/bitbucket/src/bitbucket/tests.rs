//! Comprehensive unit tests for the Bitbucket Cloud connector (IAN-217).

use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::PermissionsExt,
    process::Command,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use chrono::{DateTime, Days, NaiveDate, TimeDelta, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, RunFailure, TokenSeal,
    client::{
        AccountRef, ApiToken, ApprovalEvent, CallFailure, ParticipantRecord, RepositoryInfo,
        RepositoryPermission, SourceError, UpdateEvent, WorkspaceMember, WorkspacePermission,
        classify_forbidden, validate_api_base_url,
    },
    constants::{
        API_ORIGIN, HEADER_ACCEPTED_OAUTH_SCOPES, HEADER_OAUTH_SCOPES, INITIAL_PR_LOOKBACK_HOURS,
        SCOPE_PULLREQUEST_READ, SCOPE_PURPOSES, SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ,
        TOKEN_FILE_ENV, WORKSPACE_ENV, valid_workspace_slug,
    },
    fixture_seal,
    rules::{
        self, ACCOUNTS_LINKED_TO_PEOPLE, APPROVALS_REQUIRED_TO_MERGE, APPROVED_PUBLIC_REPOSITORIES,
        APPROVED_SERVICE_ACCOUNTS, APPROVED_WORKSPACE_ADMINS, CATALOG, EMERGENCY_TITLE_MARKER,
        IN_SCOPE_REPOSITORIES_COVERED, JUDGES, MANUAL_EVIDENCE_PERIOD_DAYS, MEMBERS_2FA,
        MERGED_PR_APPROVED, NotCoveredChange, PARAMETERS, PRODUCTION_BRANCH_RESTRICTED,
        PullRequestObserved, REPOSITORY_VISIBILITY_APPROVED, RETROSPECTIVE_WINDOW_DAYS, RULES,
        ReplayError, RepositoryDecision, RepositoryMergedPrInputs, RunInputs,
        StoredRepositoryDecision, WORKSPACE_2FA_REQUIRED, WORKSPACE_ADMINS_APPROVED,
    },
    schedule::{ObservationContext, budget, observe},
    test_support::{
        FakeBitbucket, FakeMember, Page, REPO_CORE_UUID, REPO_DOCS_UUID, TEST_ACCOUNT_EMAIL,
        TEST_BB_WORKSPACE, TEST_TOKEN, TEST_WORKSPACE_ID, USER_ANA_UUID, USER_BEN_UUID,
        USER_BOT_UUID, USER_CLEO_UUID, northwind_hr_roster, northwind_manual_evidence,
        northwind_settings, northwind_stored_repositories, retro_approval, with_param,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, Observation, Outcome, Provider,
        health::{HealthChange, HealthState},
        portable,
    },
    hr_roster, secret_file,
    server_secret::EncryptionSecret,
    test_settings::{Settings, Value as SettingValue},
};

fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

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

fn base_pr(id: u64, title: &str) -> PullRequestObserved {
    PullRequestObserved {
        repository_uuid: REPO_CORE_UUID.to_owned(),
        repository_full_name: "northwind/core-api".to_owned(),
        production_branch: "main".to_owned(),
        pull_request_id: id,
        title_as_read: title.to_owned(),
        author: Some(AccountRef {
            uuid: Some(USER_ANA_UUID.to_owned()),
            account_id: Some("acct-ana".to_owned()),
            display_name: Some("Ana Silva".to_owned()),
            email: None,
        }),
        destination_branch: Some("main".to_owned()),
        destination_commit: Some("111111111111".to_owned()),
        merge_commit: Some("999999999999".to_owned()),
        closed_by: None,
        created_on: Some(ts("2026-12-01T09:00:00Z")),
        updated_on: Some(ts("2026-12-01T12:00:00Z")),
        detail_failure: None,
        participants_complete: true,
        participants: vec![ParticipantRecord {
            user_uuid: Some(USER_BEN_UUID.to_owned()),
            display_name: Some("Ben Park".to_owned()),
            participant_role: Some("REVIEWER".to_owned()),
            approved: true,
            state: Some("approved".to_owned()),
            participated_on: Some(ts("2026-12-01T11:00:00Z")),
        }],
        activity_complete: true,
        activity_failure: None,
        approvals: vec![ApprovalEvent {
            user_uuid: Some(USER_BEN_UUID.to_owned()),
            display_name: Some("Ben Park".to_owned()),
            date: Some(ts("2026-12-01T11:00:00Z")),
        }],
        updates: vec![
            UpdateEvent {
                date: Some(ts("2026-12-01T09:00:00Z")),
                state: Some("OPEN".to_owned()),
                title: Some(title.to_owned()),
                author_uuid: Some(USER_ANA_UUID.to_owned()),
                reason: None,
                source_commit: Some("aaaa1111".to_owned()),
                source_branch: Some("feat/x".to_owned()),
                destination_commit: Some("111111111111".to_owned()),
                destination_branch: Some("main".to_owned()),
            },
            UpdateEvent {
                date: Some(ts("2026-12-01T10:00:00Z")),
                state: Some("OPEN".to_owned()),
                title: Some(title.to_owned()),
                author_uuid: Some(USER_ANA_UUID.to_owned()),
                reason: None,
                source_commit: Some("bbbb2222".to_owned()),
                source_branch: Some("feat/x".to_owned()),
                destination_commit: Some("111111111111".to_owned()),
                destination_branch: Some("main".to_owned()),
            },
            UpdateEvent {
                date: Some(ts("2026-12-01T12:00:00Z")),
                state: Some("MERGED".to_owned()),
                title: Some(title.to_owned()),
                author_uuid: Some(USER_ANA_UUID.to_owned()),
                reason: None,
                source_commit: Some("bbbb2222".to_owned()),
                source_branch: Some("feat/x".to_owned()),
                destination_commit: Some("111111111111".to_owned()),
                destination_branch: Some("main".to_owned()),
            },
        ],
        retrospective_approval: None,
    }
}

fn eval_single_pr(
    pr: PullRequestObserved,
    settings: &Settings,
    evaluated_at: DateTime<Utc>,
) -> (CheckResult, rules::PullRequestReceipt) {
    let repo = RepositoryMergedPrInputs {
        repository_uuid: REPO_CORE_UUID.to_owned(),
        repository_full_name: "northwind/core-api".to_owned(),
        production_branch: Some("main".to_owned()),
        window_from: None,
        listing_failure: None,
        pull_requests: vec![pr],
    };
    let (result, mut receipts, _) = rules::merged_pr::evaluate_repository(
        TEST_WORKSPACE_ID,
        &repo,
        settings,
        evaluated_at,
        evaluated_at,
    );
    assert_eq!(receipts.len(), 1);
    assert_portable_replays(std::slice::from_ref(&result));
    (result, receipts.pop().unwrap())
}

#[test]
fn merged_pr_covers_every_acceptance_case_and_replays_deterministically() {
    let settings = northwind_settings().merged_pr;
    let eval_inside_window = ts("2026-12-03T12:00:00Z"); // merge Dec 1 + 7d = Dec 8
    let eval_past_window = ts("2026-12-10T12:00:00Z");

    // 1. Independent approval after the last change -> Passed
    let (res, rec) = eval_single_pr(base_pr(1, "Normal change"), &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(rec.title_as_read, "Normal change");

    // 2. Approval before the last change -> Failed
    let mut pr_before = base_pr(2, "Approval stale after push");
    pr_before.approvals[0].date = Some(ts("2026-12-01T09:30:00Z")); // before 10:00 commit
    let (res, rec) = eval_single_pr(pr_before, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(rec.reason.contains("before its last source commit change"));

    // 3. Author-only approval -> Failed
    let mut pr_author_only = base_pr(3, "Self approved PR");
    pr_author_only.participants[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    pr_author_only.approvals[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    let (res, rec) = eval_single_pr(pr_author_only, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(rec.reason.contains("only by its own author"));

    // 4. Changes requested at merge -> Failed (even with another independent approval!)
    let mut pr_changes_req = base_pr(4, "Merged with changes requested");
    pr_changes_req.participants.push(ParticipantRecord {
        user_uuid: Some(USER_CLEO_UUID.to_owned()),
        display_name: Some("Cleo Ng".to_owned()),
        participant_role: Some("REVIEWER".to_owned()),
        approved: false,
        state: Some("changes_requested".to_owned()),
        participated_on: Some(ts("2026-12-01T11:30:00Z")),
    });
    let (res, rec) = eval_single_pr(pr_changes_req, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(rec.reason.contains("changes were requested"));

    // 5. Withdrawn approval (in /activity approvals, approved=false in participants) -> Failed
    let mut pr_withdrawn = base_pr(5, "Approval withdrawn before merge");
    pr_withdrawn.participants[0].approved = false;
    pr_withdrawn.participants[0].state = None;
    let (res, rec) = eval_single_pr(pr_withdrawn, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(rec.reason.contains("no longer active in participants"));

    // 6. Emergency change inside retrospective approval window -> NEVER a pass (InsufficientEvidence)
    let mut pr_emerg = base_pr(6, "[emergency] Restore checkout webhook");
    pr_emerg.participants.clear();
    pr_emerg.approvals.clear();
    let (res, rec) = eval_single_pr(pr_emerg.clone(), &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(rec.title_as_read, "[emergency] Restore checkout webhook");
    assert_eq!(rec.emergency_marker_found.as_deref(), Some("[EMERGENCY]"));
    assert_eq!(rec.retrospective_deadline, Some(ts("2026-12-08T12:00:00Z")));

    // 7. Emergency change past window without retrospective approval -> Failed
    let (res, rec) = eval_single_pr(pr_emerg.clone(), &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        rec.reason
            .contains("passed its retrospective approval deadline")
    );

    // 8. Emergency change with independent retrospective approval within window -> Passed
    let mut pr_emerg_ok = pr_emerg.clone();
    pr_emerg_ok.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ben",
        Some(USER_BEN_UUID),
        ts("2026-12-04T15:00:00Z"),
    ));
    let (res, rec) = eval_single_pr(pr_emerg_ok, &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(
        rec.retrospective_approval
            .as_ref()
            .map(|r| r.approver_member_id.as_str()),
        Some("member-ben")
    );

    // 9. Emergency change with author self-retrospective approval -> rejected (Failed past window)
    let mut pr_emerg_self = pr_emerg.clone();
    pr_emerg_self.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ana",
        Some(USER_ANA_UUID),
        ts("2026-12-04T15:00:00Z"),
    ));
    let (res, _) = eval_single_pr(pr_emerg_self, &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Failed);

    // 10. Emergency change with missing or malformed approver_bitbucket_uuid -> fails closed to
    //     InsufficientEvidence inside the window, and transitions to Failed once the deadline
    //     passes (325-3, 325-48, 325-63).
    let mut pr_emerg_no_uuid = pr_emerg.clone();
    pr_emerg_no_uuid.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ben",
        None,
        ts("2026-12-04T15:00:00Z"),
    ));
    let (res, rec) = eval_single_pr(pr_emerg_no_uuid.clone(), &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(rec.reason.contains("approverBitbucketUuid"));
    let (res_expired, rec_expired) = eval_single_pr(pr_emerg_no_uuid, &settings, eval_past_window);
    assert_eq!(res_expired.outcome(), Outcome::Failed);
    assert!(rec_expired.reason.contains("approverBitbucketUuid"));

    let mut pr_emerg_bad_uuid = pr_emerg.clone();
    pr_emerg_bad_uuid.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ben",
        Some("not-a-braced-uuid"),
        ts("2026-12-04T15:00:00Z"),
    ));
    let (res_bad_in, _) = eval_single_pr(pr_emerg_bad_uuid.clone(), &settings, eval_inside_window);
    assert_eq!(res_bad_in.outcome(), Outcome::InsufficientEvidence);
    let (res_bad_past, _) = eval_single_pr(pr_emerg_bad_uuid, &settings, eval_past_window);
    assert_eq!(res_bad_past.outcome(), Outcome::Failed);

    // 11. Emergency change with pre-merge retrospective approval -> rejected (325-3).
    let mut pr_emerg_pre_merge = pr_emerg.clone();
    pr_emerg_pre_merge.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ben",
        Some(USER_BEN_UUID),
        ts("2026-12-01T11:00:00Z"), // before 12:00 merge!
    ));
    let (res, _) = eval_single_pr(pr_emerg_pre_merge, &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Failed);

    // 12. Emergency change with late retrospective approval (after deadline) -> Failed
    let mut pr_emerg_late = pr_emerg.clone();
    pr_emerg_late.retrospective_approval = Some(retro_approval(
        REPO_CORE_UUID,
        6,
        "member-ben",
        Some(USER_BEN_UUID),
        ts("2026-12-09T00:00:00Z"),
    ));
    let (res, _) = eval_single_pr(pr_emerg_late, &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Failed);

    // 13. Unreadable/missing participants -> InsufficientEvidence
    let mut pr_no_participants = base_pr(7, "Missing participants");
    pr_no_participants.participants_complete = false;
    pr_no_participants.participants.clear();
    let (res, _) = eval_single_pr(pr_no_participants, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);

    // 14. Truncated/unreadable activity log -> InsufficientEvidence
    let mut pr_partial_activity = base_pr(8, "Truncated activity");
    pr_partial_activity.activity_complete = false;
    pr_partial_activity.activity_failure = Some(CallFailure::of(SourceError::PaginationGap));
    let (res, _) = eval_single_pr(pr_partial_activity, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);

    // 15. PR with NO source commit on its update events -> InsufficientEvidence
    let mut pr_no_source_commit = base_pr(9, "Missing source commit on updates");
    pr_no_source_commit.updates[1].source_commit = None;
    let (res, rec) = eval_single_pr(pr_no_source_commit, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(rec.reason.contains("missing source commit"));

    // 16. Unset emergency title marker or retrospective window -> InsufficientEvidence naming parameter
    let unset_marker = with_param(
        Settings::defaults(rules::MERGED_PR_PARAMETERS.parameters),
        &RETROSPECTIVE_WINDOW_DAYS,
        SettingValue::Days { days: 7 },
    );
    let (res, _) = eval_single_pr(
        base_pr(10, "Marker unset"),
        &unset_marker,
        eval_inside_window,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(res.description().contains(EMERGENCY_TITLE_MARKER.label));

    let unset_window = with_param(
        Settings::defaults(rules::MERGED_PR_PARAMETERS.parameters),
        &EMERGENCY_TITLE_MARKER,
        SettingValue::Label {
            label: "[EMERGENCY]".to_owned(),
        },
    );
    let (res, _) = eval_single_pr(
        base_pr(11, "Window unset"),
        &unset_window,
        eval_inside_window,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(res.description().contains(RETROSPECTIVE_WINDOW_DAYS.label));
}

#[test]
fn merged_pr_aggregates_per_repository_so_sibling_prs_never_mask_failures() {
    let settings = northwind_settings().merged_pr;
    let evaluated_at = ts("2026-12-03T12:00:00Z");

    let mut failing_pr = base_pr(10, "Self approved PR");
    failing_pr.participants[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    failing_pr.approvals[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    let passing_pr = base_pr(11, "Properly reviewed PR");

    let repo = RepositoryMergedPrInputs {
        repository_uuid: REPO_CORE_UUID.to_owned(),
        repository_full_name: "northwind/core-api".to_owned(),
        production_branch: Some("main".to_owned()),
        window_from: None,
        listing_failure: None,
        pull_requests: vec![failing_pr, passing_pr],
    };
    let (result, receipts, open_emergencies) = rules::merged_pr::evaluate_repository(
        TEST_WORKSPACE_ID,
        &repo,
        &settings,
        evaluated_at,
        evaluated_at,
    );
    assert_eq!(result.collection().target.id, REPO_CORE_UUID);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].outcome, Outcome::Failed);
    assert_eq!(receipts[1].outcome, Outcome::Passed);
    assert!(open_emergencies.is_empty());
    assert_portable_replays(std::slice::from_ref(&result));
}

// ============================================================================
// 3. Three manual evidence tests (pass, fail, insufficient + replay)
// ============================================================================

#[test]
fn manual_evidence_rules_cover_pass_fail_expired_wrong_branch_missing_and_unset() {
    let now = ts("2026-12-07T12:00:00Z");
    let today = now.date_naive();
    let settings = with_param(
        Settings::defaults(rules::BRANCH_RESTRICTED_PARAMETERS.parameters),
        &MANUAL_EVIDENCE_PERIOD_DAYS,
        SettingValue::Days { days: 30 },
    );
    let unset = Settings::defaults(rules::BRANCH_RESTRICTED_PARAMETERS.parameters);
    let repo_target = crate::connector_contract::Target {
        id: REPO_CORE_UUID.to_owned(),
        name: "northwind/core-api".to_owned(),
    };
    let ws_target = crate::connector_contract::Target {
        id: TEST_BB_WORKSPACE.to_owned(),
        name: TEST_BB_WORKSPACE.to_owned(),
    };

    let mut records = northwind_manual_evidence(today, now);
    for (rule, requires_branch, target, branch, rec_idx) in [
        (
            PRODUCTION_BRANCH_RESTRICTED,
            true,
            repo_target.clone(),
            Some("main"),
            0usize,
        ),
        (
            APPROVALS_REQUIRED_TO_MERGE,
            true,
            repo_target.clone(),
            Some("main"),
            1usize,
        ),
        (
            WORKSPACE_2FA_REQUIRED,
            false,
            ws_target.clone(),
            None,
            4usize,
        ),
    ] {
        let pass = rules::manual::evaluate_manual_rule(
            TEST_WORKSPACE_ID,
            rule,
            requires_branch,
            target.clone(),
            branch,
            Some(&records[rec_idx]),
            &settings,
            now,
            now,
        );
        assert_eq!(
            pass.outcome(),
            Outcome::Passed,
            "pass failed for {}",
            rule.id
        );

        let mut failed_rec = records[rec_idx].clone();
        failed_rec.outcome = Outcome::Failed;
        let fail = rules::manual::evaluate_manual_rule(
            TEST_WORKSPACE_ID,
            rule,
            requires_branch,
            target.clone(),
            branch,
            Some(&failed_rec),
            &settings,
            now,
            now,
        );
        assert_eq!(
            fail.outcome(),
            Outcome::Failed,
            "fail failed for {}",
            rule.id
        );

        let mut expired_rec = records[rec_idx].clone();
        expired_rec.evidence_date = today.checked_sub_days(Days::new(31)).unwrap();
        let expired = rules::manual::evaluate_manual_rule(
            TEST_WORKSPACE_ID,
            rule,
            requires_branch,
            target.clone(),
            branch,
            Some(&expired_rec),
            &settings,
            now,
            now,
        );
        assert_eq!(expired.outcome(), Outcome::InsufficientEvidence);

        let missing = rules::manual::evaluate_manual_rule(
            TEST_WORKSPACE_ID,
            rule,
            requires_branch,
            target.clone(),
            branch,
            None,
            &settings,
            now,
            now,
        );
        assert_eq!(missing.outcome(), Outcome::InsufficientEvidence);

        let unset_res = rules::manual::evaluate_manual_rule(
            TEST_WORKSPACE_ID,
            rule,
            requires_branch,
            target.clone(),
            branch,
            Some(&records[rec_idx]),
            &unset,
            now,
            now,
        );
        assert_eq!(unset_res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            unset_res.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet]
        );
        assert_eq!(
            unset_res.blocking_settings(),
            &[MANUAL_EVIDENCE_PERIOD_DAYS.key]
        );
        assert!(
            unset_res
                .description()
                .contains(MANUAL_EVIDENCE_PERIOD_DAYS.label)
        );

        assert_portable_replays(&[pass, fail, expired, missing, unset_res]);
    }

    records[0].production_branch = Some("develop".to_owned());
    let wrong_branch = rules::manual::evaluate_manual_rule(
        TEST_WORKSPACE_ID,
        PRODUCTION_BRANCH_RESTRICTED,
        true,
        repo_target,
        Some("main"),
        Some(&records[0]),
        &settings,
        now,
        now,
    );
    assert_eq!(wrong_branch.outcome(), Outcome::InsufficientEvidence);
    assert_portable_replays(&[wrong_branch]);
}

// ============================================================================
// 4. Automated workspace, admin, HR linkage, visibility, and coverage rules
// ============================================================================

#[tokio::test]
async fn members_2fa_and_workspace_admins_fail_and_non_admin_403_keeps_run_healthy() {
    // Case A: Non-admin dedicated Atlassian account -> 403 WorkspaceAdminRequired ->
    // InsufficientEvidence naming reason, while run stays complete/healthy (325-18).
    let fake = FakeBitbucket::start().await;
    fake.set_workspace_admin(false);
    let now = Utc::now();
    let collected = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert!(
        collected.failure.is_none(),
        "WorkspaceAdminRequired must not fail run completion"
    );
    assert_eq!(
        collected.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    let mfa = find_checks(&collected.evaluated.results, MEMBERS_2FA.id)[0];
    assert_eq!(mfa.outcome(), Outcome::InsufficientEvidence);
    assert!(mfa.description().contains("workspace administrator"));

    let admins = find_checks(&collected.evaluated.results, WORKSPACE_ADMINS_APPROVED.id)[0];
    assert_eq!(admins.outcome(), Outcome::InsufficientEvidence);
    assert!(admins.description().contains("workspace administrator"));

    let linked = find_checks(&collected.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(linked.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        collected.evaluated.receipt.replay().unwrap().len(),
        collected.evaluated.results.len()
    );

    // Case B: One member has has_2fa_enabled = false & one unapproved workspace owner -> both Fail
    let fake_fail = FakeBitbucket::start().await;
    fake_fail.set(
        "/2.0/workspaces/northwind/permissions/repositories?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva", "has_2fa_enabled": true}},
                {"user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park", "has_2fa_enabled": false}},
                {"user": {"uuid": USER_BOT_UUID, "display_name": "Compliance Bot", "has_2fa_enabled": true}}
            ]
        })),
    );
    fake_fail.set(
        "/2.0/workspaces/northwind/permissions?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"}, "permission": "owner"},
                {"user": {"uuid": USER_BEN_UUID, "display_name": "Ben Park"}, "permission": "owner"},
                {"user": {"uuid": USER_BOT_UUID, "display_name": "Compliance Bot"}, "permission": "owner"}
            ]
        })),
    );
    let collected_fail = observe(
        &fake_fail.client(),
        Some(&fake_fail.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(&collected_fail.evaluated.results, MEMBERS_2FA.id)[0].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        find_checks(
            &collected_fail.evaluated.results,
            WORKSPACE_ADMINS_APPROVED.id
        )[0]
        .outcome(),
        Outcome::Failed
    );
    collected_fail.evaluated.receipt.replay().unwrap();

    // Case C: Missing `permission` property on /permissions & missing member on /permissions/repositories -> InsufficientEvidence
    let fake_missing = FakeBitbucket::start().await;
    fake_missing.set(
        "/2.0/workspaces/northwind/permissions?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"}}
            ]
        })),
    );
    fake_missing.set(
        "/2.0/workspaces/northwind/permissions/repositories?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva", "has_2fa_enabled": true}}
            ]
        })),
    );
    let collected_missing = observe(
        &fake_missing.client(),
        Some(&fake_missing.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(&collected_missing.evaluated.results, MEMBERS_2FA.id)[0].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        find_checks(
            &collected_missing.evaluated.results,
            WORKSPACE_ADMINS_APPROVED.id
        )[0]
        .outcome(),
        Outcome::InsufficientEvidence
    );
    collected_missing.evaluated.receipt.replay().unwrap();

    // Case D: Unapproved owner spoofing an approved admin's immutable UUID via `display_name`
    // must still fail (325-31: immutable identifiers only, never display_name).
    let fake_spoof = FakeBitbucket::start().await;
    fake_spoof.set(
        "/2.0/workspaces/northwind/permissions?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"}, "permission": "owner"},
                {"user": {"uuid": USER_BEN_UUID, "display_name": USER_ANA_UUID}, "permission": "owner"},
                {"user": {"uuid": USER_BOT_UUID, "display_name": "Compliance Bot"}, "permission": "owner"}
            ]
        })),
    );
    let collected_spoof = observe(
        &fake_spoof.client(),
        Some(&fake_spoof.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(
            &collected_spoof.evaluated.results,
            WORKSPACE_ADMINS_APPROVED.id
        )[0]
        .outcome(),
        Outcome::Failed
    );
    collected_spoof.evaluated.receipt.replay().unwrap();
}

#[tokio::test]
async fn accounts_linked_handles_email_batching_leaver_unmatched_and_immutable_ids() {
    let now = Utc::now();

    // 1. No HR connector / roster -> InsufficientEvidence explaining why
    let fake = FakeBitbucket::start().await;
    let mut ctx_no_hr = base_context(now);
    ctx_no_hr.hr_roster = hr_roster::Latest::None;
    let no_hr = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_no_hr,
        Instant::now() + budget(),
    )
    .await;
    let check = find_checks(&no_hr.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(check.description().contains("No HR people source"));
    no_hr.evaluated.receipt.replay().unwrap();

    // 2. Leaver still in Bitbucket workspace -> Failed even when approved_service_accounts lists
    //    their UUID or is unset (325-31: HR Leaver check cannot be bypassed).
    let fake_leaver = FakeBitbucket::start().await;
    fake_leaver.set_members(
        TEST_BB_WORKSPACE,
        vec![
            FakeMember {
                uuid: USER_ANA_UUID.to_owned(),
                account_id: "acct-ana".to_owned(),
                display_name: "Ana Silva".to_owned(),
                email: Some("ana@northwind.example".to_owned()),
            },
            FakeMember {
                uuid: USER_CLEO_UUID.to_owned(),
                account_id: "acct-cleo".to_owned(),
                display_name: "Cleo Ng".to_owned(),
                email: Some("cleo@northwind.example".to_owned()),
            },
        ],
    );
    let mut ctx_leaver = base_context(now);
    ctx_leaver.settings.accounts_linked = with_param(
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names {
            names: vec![USER_CLEO_UUID.to_owned()],
        },
    );
    let leaver_run = observe(
        &fake_leaver.client(),
        Some(&fake_leaver.token()),
        None,
        ctx_leaver,
        Instant::now() + budget(),
    )
    .await;
    let leaver_check = find_checks(&leaver_run.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(leaver_check.outcome(), Outcome::Failed);
    leaver_run.evaluated.receipt.replay().unwrap();

    // 3. Unmatched account when approved_service_accounts is confirmed empty (State::None) -> Failed
    let mut ctx_empty_service = base_context(now);
    ctx_empty_service.settings.accounts_linked = with_param(
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names { names: Vec::new() },
    );
    let unmatched_run = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_empty_service,
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(
            &unmatched_run.evaluated.results,
            ACCOUNTS_LINKED_TO_PEOPLE.id
        )[0]
        .outcome(),
        Outcome::Failed
    );
    unmatched_run.evaluated.receipt.replay().unwrap();

    // 3b. Unlinked member spoofing an approved service account UUID via `display_name` still fails
    //     (325-31: immutable identifiers only, never display_name).
    let fake_spoof_svc = FakeBitbucket::start().await;
    fake_spoof_svc.set_members(
        TEST_BB_WORKSPACE,
        vec![
            FakeMember {
                uuid: USER_ANA_UUID.to_owned(),
                account_id: "acct-ana".to_owned(),
                display_name: "Ana Silva".to_owned(),
                email: Some("ana@northwind.example".to_owned()),
            },
            FakeMember {
                uuid: "{eeee0005-0000-0000-0000-000000000005}".to_owned(),
                account_id: "acct-rogue".to_owned(),
                display_name: USER_BOT_UUID.to_owned(),
                email: Some("rogue@external.example".to_owned()),
            },
        ],
    );
    let spoof_svc_run = observe(
        &fake_spoof_svc.client(),
        Some(&fake_spoof_svc.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(
            &spoof_svc_run.evaluated.results,
            ACCOUNTS_LINKED_TO_PEOPLE.id
        )[0]
        .outcome(),
        Outcome::Failed
    );
    spoof_svc_run.evaluated.receipt.replay().unwrap();

    // 4. Incomplete HR roster -> InsufficientEvidence
    let mut ctx_incomplete = base_context(now);
    let mut incomplete_hr = northwind_hr_roster(now);
    incomplete_hr.roster.complete = false;
    ctx_incomplete.hr_roster = hr_roster::Latest::One(incomplete_hr);
    let incomplete_run = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_incomplete,
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(
            &incomplete_run.evaluated.results,
            ACCOUNTS_LINKED_TO_PEOPLE.id
        )[0]
        .outcome(),
        Outcome::InsufficientEvidence
    );
    incomplete_run.evaluated.receipt.replay().unwrap();

    // 5. Email query rejected (403 non-admin) -> InsufficientEvidence without failing run.
    let fake_no_email = FakeBitbucket::start().await;
    fake_no_email.set_email_query_override(Some(Page::status(
        StatusCode::FORBIDDEN,
        json!({"error": {"message": "Access denied. You must be an administrator of this workspace."}}),
    )));
    let no_email_run = observe(
        &fake_no_email.client(),
        Some(&fake_no_email.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(
            &no_email_run.evaluated.results,
            ACCOUNTS_LINKED_TO_PEOPLE.id
        )[0]
        .outcome(),
        Outcome::InsufficientEvidence
    );
    assert!(no_email_run.failure.is_none());
    no_email_run.evaluated.receipt.replay().unwrap();

    // 6. Batched `q=user.email IN (...)` for > 90 HR emails (195 emails -> 3 batches: 90, 90, 15).
    let fake_batch = FakeBitbucket::start().await;
    let mut people = Vec::new();
    for idx in 0..195usize {
        people.push(hr_roster::Person {
            id: format!("emp-{idx:03}"),
            status: hr_roster::Status::Active,
            source_status: "ACTIVE".to_owned(),
            start_date: NaiveDate::from_ymd_opt(2024, 1, 1),
            end_date: None,
            work_email: Some(format!("user{idx:03}@northwind.example")),
            manager_id: None,
            department: Some("Engineering".to_owned()),
            title: Some("Engineer".to_owned()),
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        });
    }
    people[0].work_email = Some("ana@northwind.example".to_owned());
    people[194].work_email = Some("ben@northwind.example".to_owned());
    let mut ctx_batch = base_context(now);
    ctx_batch.hr_roster = hr_roster::Latest::One(hr_roster::Recorded {
        provider: Provider::Rippling,
        roster: hr_roster::Roster {
            as_of: now,
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    });
    let batch_run = observe(
        &fake_batch.client(),
        Some(&fake_batch.token()),
        None,
        ctx_batch,
        Instant::now() + budget(),
    )
    .await;
    assert!(batch_run.failure.is_none());
    assert_eq!(
        find_checks(&batch_run.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0].outcome(),
        Outcome::Passed
    );
    let email_batch_calls = fake_batch
        .requests()
        .into_iter()
        .filter(|r| r.contains("/members?") && r.contains("q=user.email"))
        .count();
    assert_eq!(
        email_batch_calls, 3,
        "195 emails must split into 3 batches of <= 90"
    );
}

#[tokio::test]
async fn visibility_fails_closed_when_is_private_missing_and_coverage_detects_drift() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();

    // 1. Public repo with unset list -> InsufficientEvidence; private repo still Passes!
    let mut ctx_unset = base_context(now);
    ctx_unset.settings.repository_visibility =
        Settings::defaults(rules::REPOSITORY_VISIBILITY_PARAMETERS.parameters);
    let run_unset = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_unset,
        Instant::now() + budget(),
    )
    .await;
    let vis_checks = find_checks(
        &run_unset.evaluated.results,
        REPOSITORY_VISIBILITY_APPROVED.id,
    );
    assert_eq!(vis_checks.len(), 2);
    assert_eq!(
        vis_checks
            .iter()
            .find(|c| c.collection().target.id == REPO_CORE_UUID)
            .unwrap()
            .outcome(),
        Outcome::Passed
    );
    assert_eq!(
        vis_checks
            .iter()
            .find(|c| c.collection().target.id == REPO_DOCS_UUID)
            .unwrap()
            .outcome(),
        Outcome::InsufficientEvidence
    );
    run_unset.evaluated.receipt.replay().unwrap();

    // 2. Missing `is_private` on repository response -> fails closed to InsufficientEvidence (325-44).
    let fake_unknown_vis = FakeBitbucket::start().await;
    fake_unknown_vis.set(
        "/2.0/repositories/northwind?pagelen=100",
        Page::ok(json!({
            "values": [
                {
                    "uuid": REPO_CORE_UUID,
                    "slug": "core-api",
                    "full_name": "northwind/core-api",
                    "mainbranch": {"name": "main"}
                },
                {
                    "uuid": REPO_DOCS_UUID,
                    "slug": "public-docs",
                    "full_name": "northwind/public-docs",
                    "is_private": false,
                    "mainbranch": {"name": "main"}
                }
            ]
        }))
        .then("/2.0/repositories/northwind?pagelen=100&page=2"),
    );
    let run_unknown = observe(
        &fake_unknown_vis.client(),
        Some(&fake_unknown_vis.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    let core_vis = find_checks(
        &run_unknown.evaluated.results,
        REPOSITORY_VISIBILITY_APPROVED.id,
    )
    .into_iter()
    .find(|c| c.collection().target.id == REPO_CORE_UUID)
    .unwrap();
    assert_eq!(core_vis.outcome(), Outcome::InsufficientEvidence);
    assert_portable_replays(&run_unknown.evaluated.results);

    // 3. Public repo with confirmed empty approved list -> Failed
    let mut ctx_empty = base_context(now);
    ctx_empty.settings.repository_visibility = with_param(
        Settings::defaults(rules::REPOSITORY_VISIBILITY_PARAMETERS.parameters),
        &APPROVED_PUBLIC_REPOSITORIES,
        SettingValue::Names { names: Vec::new() },
    );
    let run_fail_vis = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_empty,
        Instant::now() + budget(),
    )
    .await;
    let docs_vis = find_checks(
        &run_fail_vis.evaluated.results,
        REPOSITORY_VISIBILITY_APPROVED.id,
    )
    .into_iter()
    .find(|c| c.collection().target.id == REPO_DOCS_UUID)
    .unwrap();
    assert_eq!(docs_vis.outcome(), Outcome::Failed);
    run_fail_vis.evaluated.receipt.replay().unwrap();

    // 4. In-scope coverage: missing selected repo, undecided repo, renamed selected repo -> Failed
    let mut stored = northwind_stored_repositories();
    stored[0].decided_name = Some("northwind/legacy-core-api".to_owned());
    stored.pop();
    stored.push(StoredRepositoryDecision {
        repository_uuid: "{44444444-4444-4444-4444-444444444444}".to_owned(),
        slug: "payments".to_owned(),
        full_name: "northwind/payments".to_owned(),
        main_branch: Some("main".to_owned()),
        production_branch: Some("main".to_owned()),
        is_private: Some(true),
        accessible: true,
        decision: Some(RepositoryDecision::Selected),
        decided_name: Some("northwind/payments".to_owned()),
        out_of_scope_reason: None,
    });
    let mut ctx_cov = base_context(now);
    ctx_cov.stored_repositories = stored;
    let run_cov = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx_cov,
        Instant::now() + budget(),
    )
    .await;
    let cov = find_checks(&run_cov.evaluated.results, IN_SCOPE_REPOSITORIES_COVERED.id)[0];
    assert_eq!(cov.outcome(), Outcome::Failed);
    let not_covered = &run_cov.evaluated.receipt.not_covered;
    assert!(not_covered.iter().any(|e| {
        e.change == NotCoveredChange::NotListedForToken
            && e.detail.contains("not listed for this token")
    }));
    assert!(
        not_covered
            .iter()
            .any(|e| e.change == NotCoveredChange::Undecided)
    );
    assert!(not_covered.iter().any(|e| {
        e.change == NotCoveredChange::Renamed
            && e.previous_name.as_deref() == Some("northwind/legacy-core-api")
    }));
    run_cov.evaluated.receipt.replay().unwrap();

    // 5. Repository listing cut short on page 2 -> InsufficientEvidence
    let fake_cut = FakeBitbucket::start().await;
    fake_cut.set(
        "/2.0/repositories/northwind?pagelen=100&page=2",
        Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": {"message": "boom"}}),
        ),
    );
    let run_cut = observe(
        &fake_cut.client(),
        Some(&fake_cut.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        find_checks(&run_cut.evaluated.results, IN_SCOPE_REPOSITORIES_COVERED.id)[0].outcome(),
        Outcome::InsufficientEvidence
    );
    run_cut.evaluated.receipt.replay().unwrap();
}

// ============================================================================
// 5. Provider error classification, short-circuit, dual scopes & string detail
// ============================================================================

#[tokio::test]
async fn classifies_401_403_string_detail_dual_scope_and_429_short_circuit() {
    let now = Utc::now();

    // 401: Expired/invalid API token -> Revoked with reason: None (325-18) and immediate short-circuit.
    let fake_401 = FakeBitbucket::start().await;
    fake_401.refuse_token();
    let run_401 = observe(
        &fake_401.client(),
        Some(&fake_401.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_401.failure, Some(RunFailure::TokenRefused));
    assert_eq!(
        run_401.health,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );
    assert_eq!(
        fake_401.requests().len(),
        1,
        "401 on workspace() must short-circuit with zero further requests"
    );

    // Unreadable token (`None`) -> Revoked with reason: None (325-18).
    let run_unreadable = observe(
        &fake_401.client(),
        None,
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_unreadable.failure, Some(RunFailure::TokenUnreadable));
    assert_eq!(
        run_unreadable.health,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );

    // 403 with string `error.detail` (not object) -> ScopeDenied naming missing scope (325-30).
    let fake_403_str = FakeBitbucket::start().await;
    fake_403_str.set_string_scope_detail(true);
    fake_403_str.revoke_scope(SCOPE_PULLREQUEST_READ);
    let run_403 = observe(
        &fake_403_str.client(),
        Some(&fake_403_str.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_403.failure, Some(RunFailure::ScopeDenied));
    assert_eq!(
        run_403.evaluated.receipt.missing_scopes,
        vec![SCOPE_PULLREQUEST_READ.to_owned()]
    );
    let pr_check = find_checks(&run_403.evaluated.results, MERGED_PR_APPROVED.id)[0];
    assert_eq!(pr_check.outcome(), Outcome::InsufficientEvidence);
    assert!(pr_check.description().contains(SCOPE_PULLREQUEST_READ));
    assert_eq!(run_403.health.state, HealthState::Degraded);
    run_403.evaluated.receipt.replay().unwrap();

    // 403 on `/permissions/repositories` when `read:workspace:bitbucket` is revoked (even though
    // `read:repository:bitbucket` is granted!) -> ScopeDenied naming `read:workspace:bitbucket`,
    // NOT misclassified as WorkspaceAdminRequired (325-30).
    let fake_dual = FakeBitbucket::start().await;
    fake_dual.revoke_scope(SCOPE_WORKSPACE_READ);
    let repo_perms = fake_dual
        .client()
        .repository_permissions(
            &fake_dual.token(),
            None,
            TEST_BB_WORKSPACE,
            false, // workspace_scope_verified
            true,  // repository_scope_verified
            Instant::now() + budget(),
        )
        .await;
    let perm_fail = repo_perms.failure.unwrap();
    assert_eq!(perm_fail.error, SourceError::ScopeDenied);
    assert_eq!(
        perm_fail.missing_scope.as_deref(),
        Some(SCOPE_WORKSPACE_READ)
    );

    let fake_dual_repo = FakeBitbucket::start().await;
    fake_dual_repo.revoke_scope(SCOPE_REPOSITORY_READ);
    let repo_perms_missing_repo = fake_dual_repo
        .client()
        .repository_permissions(
            &fake_dual_repo.token(),
            None,
            TEST_BB_WORKSPACE,
            true,  // workspace_scope_verified
            false, // repository_scope_verified
            Instant::now() + budget(),
        )
        .await;
    let perm_fail_repo = repo_perms_missing_repo.failure.unwrap();
    assert_eq!(perm_fail_repo.error, SourceError::ScopeDenied);
    assert_eq!(
        perm_fail_repo.missing_scope.as_deref(),
        Some(SCOPE_REPOSITORY_READ)
    );

    // 429 on `repositories` short-circuits immediately (325-32) — zero calls to /pullrequests,
    // /members, /permissions!
    let fake_429 = FakeBitbucket::start().await;
    fake_429.rate_limit(
        "/2.0/repositories/northwind?pagelen=100",
        "1000",
        "repositories",
        true,
        120,
    );
    let run_429 = observe(
        &fake_429.client(),
        Some(&fake_429.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_429.failure, Some(RunFailure::RateLimited));
    assert_eq!(run_429.health.state, HealthState::Degraded);
    let reqs_429 = fake_429.requests();
    assert_eq!(
        reqs_429.len(),
        2,
        "429 on repositories must short-circuit after workspace + repositories: {reqs_429:?}"
    );

    // Non-admin 403 must NEVER shadow RateLimited (325-18).
    let fake_shadow = FakeBitbucket::start().await;
    fake_shadow.set_workspace_admin(false);
    fake_shadow.rate_limit(
        "/2.0/workspaces/northwind/permissions/repositories?pagelen=100",
        "1000",
        "permissions",
        true,
        60,
    );
    let run_shadow = observe(
        &fake_shadow.client(),
        Some(&fake_shadow.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_shadow.failure, Some(RunFailure::RateLimited));
    assert_eq!(run_shadow.health.state, HealthState::Degraded);

    // Mid-run 401 on PR detail short-circuits immediately (325-32).
    let fake_mid_401 = FakeBitbucket::start().await;
    fake_mid_401.set(
        "/2.0/repositories/northwind/core-api/pullrequests/101",
        Page::status(
            StatusCode::UNAUTHORIZED,
            json!({"error": {"message": "Token revoked mid-run"}}),
        ),
    );
    let run_mid_401 = observe(
        &fake_mid_401.client(),
        Some(&fake_mid_401.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_mid_401.failure, Some(RunFailure::TokenRefused));
    assert_eq!(
        run_mid_401.health,
        HealthChange {
            state: HealthState::Revoked,
            reason: None,
        }
    );
    assert!(
        !fake_mid_401
            .requests()
            .iter()
            .any(|r| r.contains("/members") || r.contains("/permissions")),
        "mid-run 401 must skip members and permissions"
    );

    // Non-fatal workspace() failure (500) is preserved in RunInputs (325-32).
    let fake_ws_500 = FakeBitbucket::start().await;
    fake_ws_500.set(
        "/2.0/workspaces/northwind",
        Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": {"message": "upstream blip"}}),
        ),
    );
    let run_ws_500 = observe(
        &fake_ws_500.client(),
        Some(&fake_ws_500.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert!(
        run_ws_500
            .evaluated
            .receipt
            .inputs
            .workspace_failure
            .is_some()
    );
    assert_eq!(run_ws_500.failure, Some(RunFailure::Unavailable));

    // Cross-origin `next` link is refused as InvalidResponse (prevents credential exfiltration).
    let fake_cross = FakeBitbucket::start().await;
    fake_cross.set(
        "/2.0/repositories/northwind?pagelen=100",
        Page::ok(json!({"values": []})).then("https://evil.example/2.0/repositories/northwind"),
    );
    let cross_listing = fake_cross
        .client()
        .repositories(
            &fake_cross.token(),
            None,
            TEST_BB_WORKSPACE,
            Instant::now() + budget(),
        )
        .await;
    assert_eq!(
        cross_listing.failure.unwrap().error,
        SourceError::InvalidResponse
    );
}

#[tokio::test]
async fn fake_bitbucket_enforces_pagelen_50_on_pr_endpoints_and_90_email_limit() {
    let fake = FakeBitbucket::start().await;
    let http = reqwest::Client::new();

    // PR listing with pagelen=100 must be rejected with HTTP 400 (325-8).
    let resp = http
        .get(format!(
            "{}2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=100",
            fake.origin
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // PR activity with pagelen=100 must be rejected with HTTP 400 (325-8).
    let resp = http
        .get(format!(
            "{}2.0/repositories/northwind/core-api/pullrequests/101/activity?pagelen=100",
            fake.origin
        ))
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Email batch with 91 emails in one query must be rejected with HTTP 400 (325-10).
    let too_many = (0..91)
        .map(|i| format!("\"u{i}@northwind.example\""))
        .collect::<Vec<_>>()
        .join(",");
    let resp = http
        .get(format!("{}2.0/workspaces/northwind/members", fake.origin))
        .query(&[
            ("pagelen", "100"),
            ("q", &format!("user.email IN ({too_many})")),
            ("fields", "+values.user.email"),
        ])
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ============================================================================
// 6. Portable 64 KiB MAX_BYTES stress test across all 9 rules (325-14)
// ============================================================================

#[test]
fn large_population_exports_stay_under_64_kib_and_replay_across_all_nine_rules() {
    let now = ts("2026-12-07T12:00:00Z");
    let today = now.date_naive();

    // 120 PRs on one repository, each with long title + 16 updates (exceeds 64 KiB before trim).
    let mut prs = Vec::with_capacity(120);
    for id in 1..=120u64 {
        let mut pr = base_pr(
            id,
            &format!("PR #{id} {}", "very-long-pull-request-subject-".repeat(12)),
        );
        for extra in 0..16u32 {
            pr.updates.push(UpdateEvent {
                date: Some(ts("2026-12-01T09:10:00Z")),
                state: Some("OPEN".to_owned()),
                title: Some("update".to_owned()),
                author_uuid: Some(USER_ANA_UUID.to_owned()),
                reason: Some("routine update".to_owned()),
                source_commit: Some(format!("{extra:012x}")),
                source_branch: Some("feat/large".to_owned()),
                destination_commit: Some("111111111111".to_owned()),
                destination_branch: Some("main".to_owned()),
            });
        }
        if id % 10 == 0 {
            pr.participants[0].user_uuid = Some(USER_ANA_UUID.to_owned());
            pr.approvals[0].user_uuid = Some(USER_ANA_UUID.to_owned());
        }
        prs.push(pr);
    }

    // Size the workspace member population from `portable::MAX_BYTES` so even the 50% 2SV-disabled
    // subset in `bitbucket-members-2fa` starts above `portable::MAX_BYTES` before trimming.
    let sample_disabled_obs = Observation {
        key: "member-2fa-off-00000000-0000-0000-0000-000000000001".to_owned(),
        label: format!("2SV disabled: Member Number 1 {}", "x".repeat(80)),
        detail: format!(
            "Workspace member Member Number 1 {} ({{00000000-0000-0000-0000-000000000001}}) has has_2fa_enabled = false.",
            "x".repeat(80)
        ),
        source: "Bitbucket repository permissions".to_owned(),
        observed_at: now,
    };
    let disabled_obs_bytes = serde_json::to_vec(&sample_disabled_obs).unwrap().len() + 1;
    let member_count = ((portable::MAX_BYTES / disabled_obs_bytes + 8) * 2) as u32;

    let mut members = Vec::with_capacity(member_count as usize);
    let mut ws_perms = Vec::with_capacity(member_count as usize);
    let mut repo_perms = Vec::with_capacity(member_count as usize);
    for idx in 0..member_count {
        let uuid = format!("{{00000000-0000-0000-0000-{idx:012}}}");
        members.push(WorkspaceMember {
            uuid: uuid.clone(),
            account_id: Some(format!("acct-{idx}")),
            display_name: Some(format!("Member Number {idx} {}", "x".repeat(80))),
            email: Some(format!("unknown-{idx}@external.example")),
        });
        ws_perms.push(WorkspacePermission {
            user_uuid: uuid.clone(),
            account_id: Some(format!("acct-{idx}")),
            display_name: Some(format!("Owner Number {idx} {}", "y".repeat(80))),
            email: Some(format!("unknown-{idx}@external.example")),
            permission: Some("owner".to_owned()),
        });
        repo_perms.push(RepositoryPermission {
            user_uuid: uuid,
            display_name: Some(format!("User {idx}")),
            has_2fa_enabled: Some(idx % 2 == 0),
            repository_full_name: Some("northwind/core-api".to_owned()),
            permission: Some("write".to_owned()),
        });
    }

    let mut repos = vec![RepositoryInfo {
        uuid: REPO_CORE_UUID.to_owned(),
        slug: "core-api".to_owned(),
        full_name: "northwind/core-api".to_owned(),
        main_branch: Some("main".to_owned()),
        is_private: Some(true),
        updated_on: Some(now),
    }];
    for idx in 0..180u32 {
        repos.push(RepositoryInfo {
            uuid: format!("{{55555555-0000-0000-0000-{idx:012}}}"),
            slug: format!("extra-repo-{idx}"),
            full_name: format!("northwind/extra-repo-{idx}-{}", "z".repeat(80)),
            main_branch: Some("main".to_owned()),
            is_private: Some(true),
            updated_on: Some(now),
        });
    }

    let inputs = RunInputs {
        bb_workspace: TEST_BB_WORKSPACE.to_owned(),
        bb_workspace_name: "Northwind Engineering".to_owned(),
        workspace_failure: None,
        repositories: repos,
        repositories_failure: None,
        stored_repositories: vec![northwind_stored_repositories()[0].clone()],
        merged_pr_repositories: vec![RepositoryMergedPrInputs {
            repository_uuid: REPO_CORE_UUID.to_owned(),
            repository_full_name: "northwind/core-api".to_owned(),
            production_branch: Some("main".to_owned()),
            window_from: None,
            listing_failure: None,
            pull_requests: prs,
        }],
        members,
        members_failure: None,
        member_emails_failure: None,
        workspace_permissions: ws_perms,
        workspace_permissions_failure: None,
        repository_permissions: repo_perms,
        repository_permissions_failure: None,
        hr_roster: Some(northwind_hr_roster(now).into()),
        hr_roster_conflicts: Vec::new(),
        manual_evidence: northwind_manual_evidence(today, now),
    };

    let evaluated = rules::evaluate_run(TEST_WORKSPACE_ID, inputs, &northwind_settings(), now, now);
    assert_eq!(evaluated.results.len(), 9);
    assert_portable_replays(&evaluated.results);
    for rule in [
        MERGED_PR_APPROVED,
        MEMBERS_2FA,
        WORKSPACE_ADMINS_APPROVED,
        ACCOUNTS_LINKED_TO_PEOPLE,
        IN_SCOPE_REPOSITORIES_COVERED,
    ] {
        let check = find_checks(&evaluated.results, rule.id)[0];
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "items-truncated"),
            "expected trimming (`items-truncated`) for {} above portable::MAX_BYTES ({} B)",
            rule.id,
            portable::MAX_BYTES
        );
    }
    evaluated.receipt.replay().unwrap();

    // Legacy RunInputs JSON without `hrRosterConflicts` still deserializes and replays cleanly.
    let legacy_receipt = serde_json::to_value(&evaluated.receipt).unwrap();
    assert!(legacy_receipt["inputs"].get("hrRosterConflicts").is_none());
    let restored: rules::RunReceipt = serde_json::from_value(legacy_receipt).unwrap();
    restored.replay().unwrap();

    // Multiple active HR sources fail closed on accounts-linked and replay offline via both
    // RunReceipt::replay() and portable::verify(). Keep full member list while trimming unrelated
    // large PR/repo/permission payloads already verified above.
    let mut conflict_inputs = evaluated.receipt.inputs.clone();
    conflict_inputs.hr_roster = None;
    conflict_inputs.hr_roster_conflicts = vec![Provider::Bamboohr, Provider::Deel];
    conflict_inputs.merged_pr_repositories[0]
        .pull_requests
        .truncate(4);
    conflict_inputs.repositories.truncate(4);
    conflict_inputs.workspace_permissions.truncate(4);
    conflict_inputs.repository_permissions.truncate(4);
    let conflict_eval = rules::evaluate_run(
        TEST_WORKSPACE_ID,
        conflict_inputs,
        &northwind_settings(),
        now,
        now,
    );
    let conflict_check = find_checks(&conflict_eval.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(conflict_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conflict_check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(conflict_check.description().contains("BambooHR and Deel"));
    assert_portable_replays(&conflict_eval.results);
    let replayed = conflict_eval.receipt.replay().unwrap();
    assert_eq!(replayed.len(), conflict_eval.results.len());
    let accounts_idx = conflict_eval
        .results
        .iter()
        .position(|result| result.collection().rule.id == ACCOUNTS_LINKED_TO_PEOPLE.id)
        .unwrap();
    assert_eq!(
        replayed[accounts_idx].outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn accounts_linked_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    let now = ts("2026-12-07T12:00:00Z");
    let mk_person = |id: &str, status: hr_roster::Status, email: &str| hr_roster::Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: NaiveDate::from_ymd_opt(2024, 1, 1),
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
    let mk_member = |uuid: &str, name: &str, email: &str| WorkspaceMember {
        uuid: uuid.to_owned(),
        account_id: Some(format!("acct-{name}")),
        display_name: Some(name.to_owned()),
        email: Some(email.to_owned()),
    };
    let run_with = |members: Vec<WorkspaceMember>, latest: hr_roster::Latest| {
        let (hr_roster, hr_roster_conflicts) = latest.into_parts();
        let inputs = RunInputs {
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            bb_workspace_name: "Northwind".to_owned(),
            workspace_failure: None,
            repositories: Vec::new(),
            repositories_failure: None,
            stored_repositories: Vec::new(),
            merged_pr_repositories: Vec::new(),
            members,
            members_failure: None,
            member_emails_failure: None,
            workspace_permissions: Vec::new(),
            workspace_permissions_failure: None,
            repository_permissions: Vec::new(),
            repository_permissions_failure: None,
            hr_roster: hr_roster.map(Into::into),
            hr_roster_conflicts,
            manual_evidence: Vec::new(),
        };
        let evaluated =
            rules::evaluate_run(TEST_WORKSPACE_ID, inputs, &northwind_settings(), now, now);
        let round_trip: rules::RunReceipt =
            serde_json::from_value(serde_json::to_value(&evaluated.receipt).unwrap()).unwrap();
        round_trip.replay().unwrap();
        let check = find_checks(&evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0].clone();
        assert_portable_replays(std::slice::from_ref(&check));
        check
    };

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver -> Pass
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b1", hr_roster::Status::Active, "ana@northwind.example"),
                    mk_person("b2", hr_roster::Status::Active, "overlap@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("d1", hr_roster::Status::Active, "ben@northwind.example"),
                    mk_person("d2", hr_roster::Status::Leaver, "overlap@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let pass_check = run_with(
        vec![
            mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example"),
            mk_member(USER_BEN_UUID, "Ben", "ben@northwind.example"),
            mk_member(
                "{eeee0009-0000-0000-0000-000000000009}",
                "Overlap",
                "overlap@northwind.example",
            ),
        ],
        composed,
    );
    assert_eq!(pass_check.outcome(), Outcome::Passed);
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-linkage" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("Ana") && o.detail.contains("BambooHR"))
    );
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("Ben") && o.detail.contains("Deel"))
    );
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("Overlap") && o.detail.contains("BambooHR and Deel"))
    );

    // 2. Conflicting person between sources emits hr-roster-conflict-0, prevents false Pass ->
    //    InsufficientEvidence, and preserves Failed when a non-conflicting leaver still has access.
    let conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b1", hr_roster::Status::Active, "ana@northwind.example"),
                    mk_person("b2", hr_roster::Status::Active, "carol@northwind.example"),
                    mk_person("b3", hr_roster::Status::Leaver, "cleo@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d2",
                    hr_roster::Status::NotStarted,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf_check = run_with(
        vec![
            mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example"),
            mk_member(
                "{eeee0010-0000-0000-0000-000000000010}",
                "Carol",
                "carol@northwind.example",
            ),
        ],
        conflicted.clone(),
    );
    assert_eq!(conf_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conf_check.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );

    let fail_check = run_with(
        vec![
            mk_member(
                "{eeee0010-0000-0000-0000-000000000010}",
                "Carol",
                "carol@northwind.example",
            ),
            mk_member(USER_CLEO_UUID, "Cleo", "cleo@northwind.example"),
        ],
        conflicted,
    );
    assert_eq!(fail_check.outcome(), Outcome::Failed);
    assert!(
        fail_check
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) reports HR conflicts
    //    instead of "contains no people".
    let all_conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b1",
                    hr_roster::Status::Active,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d1",
                    hr_roster::Status::NotStarted,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_conf_check = run_with(
        vec![mk_member(
            "{eeee0010-0000-0000-0000-000000000010}",
            "Carol",
            "carol@northwind.example",
        )],
        all_conflicted,
    );
    assert_eq!(all_conf_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        all_conf_check.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );
    assert!(
        !all_conf_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("contains no people"))
    );

    // 4. Incomplete source in multi-HR composition names the incomplete HR system.
    let partial = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b1",
                    hr_roster::Status::Active,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            hr_roster::Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let partial_check = run_with(
        vec![mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example")],
        partial,
    );
    assert_eq!(partial_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        partial_check
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-linkage"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );
}

#[test]
fn pre_pr_single_hr_insufficient_evidence_receipts_replay_cleanly() {
    let now = ts("2026-12-07T12:00:00Z");
    let mk_person = |id: &str, status: hr_roster::Status, email: &str| hr_roster::Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: NaiveDate::from_ymd_opt(2024, 1, 1),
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
    let mk_member = |uuid: &str, name: &str, email: &str| WorkspaceMember {
        uuid: uuid.to_owned(),
        account_id: Some(format!("acct-{name}")),
        display_name: Some(name.to_owned()),
        email: Some(email.to_owned()),
    };
    let build_inputs = |members: Vec<WorkspaceMember>, roster: hr_roster::Roster| RunInputs {
        bb_workspace: TEST_BB_WORKSPACE.to_owned(),
        bb_workspace_name: "Northwind".to_owned(),
        workspace_failure: None,
        repositories: Vec::new(),
        repositories_failure: None,
        stored_repositories: Vec::new(),
        merged_pr_repositories: Vec::new(),
        members,
        members_failure: None,
        member_emails_failure: None,
        workspace_permissions: Vec::new(),
        workspace_permissions_failure: None,
        repository_permissions: Vec::new(),
        repository_permissions_failure: None,
        hr_roster: Some(
            hr_roster::Recorded {
                provider: Provider::Rippling,
                roster,
            }
            .into(),
        ),
        hr_roster_conflicts: Vec::new(),
        manual_evidence: Vec::new(),
    };
    let assert_replays_pinned_pre_pr =
        |inputs: RunInputs, settings: &rules::RuleSettings, pinned_pre_pr_description: &str| {
            let evaluated = rules::evaluate_run(TEST_WORKSPACE_ID, inputs, settings, now, now);
            let mut receipt_json = serde_json::to_value(&evaluated.receipt).unwrap();
            let outcomes = receipt_json["outcomes"].as_array_mut().unwrap();
            let accounts_outcome = outcomes
                .iter_mut()
                .find(|entry| entry["ruleId"] == ACCOUNTS_LINKED_TO_PEOPLE.id)
                .unwrap();
            assert_eq!(accounts_outcome["outcome"], "insufficient_evidence");
            // Overwrite with the pinned pre-PR `origin/main` description so any single-HR wording
            // drift fails `receipt.replay()` with `ReplayError::OutcomeMismatch`.
            accounts_outcome["description"] =
                serde_json::Value::String(pinned_pre_pr_description.to_owned());
            let pre_pr_receipt: rules::RunReceipt = serde_json::from_value(receipt_json).unwrap();
            let verifications = pre_pr_receipt
                .replay()
                .expect("pinned pre-PR single-HR InsufficientEvidence receipt must replay cleanly");
            assert!(
                verifications
                    .iter()
                    .any(|v| v.outcome == Outcome::InsufficientEvidence)
            );
        };

    // 1. Pre-PR single-HR incomplete roster receipt.
    assert_replays_pinned_pre_pr(
        build_inputs(
            vec![mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example")],
            hr_roster::Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        &northwind_settings(),
        "Latest HR roster from rippling was not read in full; accounts cannot be judged against a partial roster.",
    );

    // 2. Pre-PR single-HR empty roster receipt.
    assert_replays_pinned_pre_pr(
        build_inputs(
            vec![mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example")],
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        &northwind_settings(),
        "Latest HR roster from rippling contains no people.",
    );

    // 3. Pre-PR single-HR ready roster with unset `approved_service_accounts` receipt.
    let mut unset_settings = northwind_settings();
    unset_settings.accounts_linked =
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters);
    assert_replays_pinned_pre_pr(
        build_inputs(
            vec![
                mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example"),
                mk_member(USER_BOT_UUID, "CI Bot", "bot@northwind.example"),
            ],
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "p-ana",
                    hr_roster::Status::Active,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        &unset_settings,
        "Matched 2 workspace member(s) against complete HR roster from rippling (1 active, 0 approved service account(s), 0 leaver(s), 0 not started, 0 unmatched, 1 pending/unidentified/ambiguous/other).",
    );

    // 4. Single-HR passing run keeps exact pre-PR observations (no `active-*` observations,
    //    provider slug `rippling` in linkage summary).
    let pass_eval = rules::evaluate_run(
        TEST_WORKSPACE_ID,
        build_inputs(
            vec![mk_member(USER_ANA_UUID, "Ana", "ana@northwind.example")],
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "p-ana",
                    hr_roster::Status::Active,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        &northwind_settings(),
        now,
        now,
    );
    let pass_check = find_checks(&pass_eval.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(pass_check.outcome(), Outcome::Passed);
    assert!(
        !pass_check
            .observations()
            .iter()
            .any(|o| o.key.starts_with("active-")),
        "single-HR must not emit multi-HR active-* observations"
    );
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-linkage" && o.detail.contains("from rippling ("))
    );
    pass_eval.receipt.replay().unwrap();
}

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

#[tokio::test]
async fn windowed_pr_collection_filters_by_checkpoint_and_retains_open_emergency_pr() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    let recent_merge = now - TimeDelta::hours(2);
    let recent_merge_str = recent_merge.to_rfc3339();
    let recent_open_str = (recent_merge - TimeDelta::minutes(30)).to_rfc3339();
    let old_checkpoint = now - TimeDelta::hours(1);

    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "id": 201,
                    "title": "[EMERGENCY] Patch billing crash",
                    "state": "MERGED",
                    "updated_on": recent_merge_str,
                    "destination": {"branch": {"name": "main"}}
                }
            ]
        })),
    );
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests/201",
        Page::ok(json!({
            "id": 201,
            "title": "[EMERGENCY] Patch billing crash",
            "state": "MERGED",
            "author": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
            "destination": {"branch": {"name": "main"}, "commit": {"hash": "111111111111"}},
            "merge_commit": {"hash": "eeeeeeeeeeee"},
            "created_on": recent_open_str,
            "updated_on": recent_merge_str,
            "participants": []
        })),
    );
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests/201/activity?pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "update": {
                        "date": recent_open_str,
                        "state": "OPEN",
                        "title": "[EMERGENCY] Patch billing crash",
                        "author": {"uuid": USER_ANA_UUID},
                        "source": {"commit": {"hash": "aaaa1111"}, "branch": {"name": "hotfix"}},
                        "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                    }
                },
                {
                    "update": {
                        "date": recent_merge_str,
                        "state": "MERGED",
                        "title": "[EMERGENCY] Patch billing crash",
                        "author": {"uuid": USER_ANA_UUID},
                        "source": {"commit": {"hash": "aaaa1111"}, "branch": {"name": "hotfix"}},
                        "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                    }
                }
            ]
        })),
    );

    // Run 1 (no checkpoint): observes emergency PR #201 inside its 7-day SLA -> retained in
    // `open_emergency_prs` and evaluated as InsufficientEvidence.
    let run1 = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run1.evaluated.open_emergency_prs.len(), 1);
    assert_eq!(run1.evaluated.open_emergency_prs[0].pull_request_id, 201);
    let check1 = find_checks(&run1.evaluated.results, MERGED_PR_APPROVED.id)
        .into_iter()
        .find(|c| c.collection().target.id == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(check1.outcome(), Outcome::InsufficientEvidence);

    // Run 2 (checkpoint after PR #201 so Bitbucket window returns 0 PRs, but retained emergency PR
    // #201 is re-evaluated with a newly recorded independent retrospective approval -> Passed and
    // cleared from `open_emergency_prs`!).
    let mut ctx2 = base_context(now);
    ctx2.pr_checkpoints.insert(
        REPO_CORE_UUID.to_ascii_lowercase(),
        ("main".to_owned(), old_checkpoint),
    );
    ctx2.open_emergency_prs.insert(
        REPO_CORE_UUID.to_ascii_lowercase(),
        run1.evaluated.open_emergency_prs.clone(),
    );
    ctx2.retrospective_approvals.push(retro_approval(
        REPO_CORE_UUID,
        201,
        "member-ben",
        Some(USER_BEN_UUID),
        now - TimeDelta::minutes(10),
    ));
    let run2 = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx2,
        Instant::now() + budget(),
    )
    .await;
    assert!(
        run2.evaluated.open_emergency_prs.is_empty(),
        "approved emergency PR must be removed from open_emergency_prs"
    );
    let check2 = find_checks(&run2.evaluated.results, MERGED_PR_APPROVED.id)
        .into_iter()
        .find(|c| c.collection().target.id == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(check2.outcome(), Outcome::Passed);
}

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

#[test]
fn checked_arithmetic_rejects_overflow_and_impossible_counts_on_replay() {
    let mfa_judge = JUDGES
        .iter()
        .find(|judge| judge.rule_id == MEMBERS_2FA.id)
        .unwrap();
    let overflow_payload = json!({
        "totalMembers": u64::MAX,
        "enabledCount": u64::MAX,
        "disabledCount": 1,
        "unknownCount": 0,
        "extraDisabledCount": 0,
        "membersComplete": true,
        "permissionsComplete": true
    });
    assert_eq!(
        (mfa_judge.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &overflow_payload,
            finished_at: Utc::now(),
        }),
        None
    );

    let cov_judge = JUDGES
        .iter()
        .find(|judge| judge.rule_id == IN_SCOPE_REPOSITORIES_COVERED.id)
        .unwrap();
    let impossible_cov = json!({
        "listingComplete": true,
        "listedCount": 2,
        "selectedCount": 1,
        "outOfScopeCount": 0,
        "undecidedCount": 0,
        "notListedForTokenCount": 5,
        "renamedCount": 0
    });
    assert_eq!(
        (cov_judge.judge)(&portable::Judged {
            settings: Settings::default(),
            judged: &impossible_cov,
            finished_at: Utc::now(),
        }),
        None
    );
}

// ============================================================================
// 11. Round-2 regression & behavior coverage (325-46, 325-48, 325-54, 325-55, 325-62, 325-63)
// ============================================================================

#[tokio::test]
async fn merged_pr_listing_puts_state_merged_inside_bbql_q_and_filters_non_merged_prs() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    let recent = (now - TimeDelta::hours(2)).to_rfc3339();
    let open_ts = (now - TimeDelta::hours(4)).to_rfc3339();

    // Seed MERGED #101 alongside OPEN #102, DECLINED #103, SUPERSEDED #104 on `main`.
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "id": 101,
                    "title": "Add invoice pagination",
                    "state": "MERGED",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "main"}}
                },
                {
                    "id": 102,
                    "title": "WIP open branch",
                    "state": "OPEN",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "main"}}
                },
                {
                    "id": 103,
                    "title": "Declined experiment",
                    "state": "DECLINED",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "main"}}
                },
                {
                    "id": 104,
                    "title": "Superseded hotfix",
                    "state": "SUPERSEDED",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "main"}}
                }
            ]
        })),
    );
    // Give the non-merged PRs valid unapproved details so if the connector ever fetches them,
    // `bitbucket-merged-pr-approved` would fail instead of passing!
    for (id, state) in [(102u64, "OPEN"), (103, "DECLINED"), (104, "SUPERSEDED")] {
        fake.set(
            &format!("/2.0/repositories/northwind/core-api/pullrequests/{id}"),
            Page::ok(json!({
                "id": id,
                "title": format!("Non-merged PR {id}"),
                "state": state,
                "author": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
                "destination": {"branch": {"name": "main"}, "commit": {"hash": "111111111111"}},
                "created_on": open_ts,
                "updated_on": recent,
                "participants": []
            })),
        );
        fake.set(
            &format!("/2.0/repositories/northwind/core-api/pullrequests/{id}/activity?pagelen=50"),
            Page::ok(json!({"values": []})),
        );
    }

    // Prove FakeBitbucket mirrors live Bitbucket Cloud: passing `state=MERGED` as a separate query
    // parameter alongside `q=updated_on <= ...` (the old buggy wire shape) ignores `state=MERGED`
    // and returns OPEN/DECLINED/SUPERSEDED PRs too.
    let http = reqwest::Client::new();
    let old_shape: serde_json::Value = http
        .get(format!(
            "{}2.0/repositories/northwind/core-api/pullrequests",
            fake.origin
        ))
        .query(&[
            ("state", "MERGED"),
            ("pagelen", "50"),
            ("q", &format!("updated_on <= {}", now.to_rfc3339())),
        ])
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        old_shape["values"].as_array().unwrap().len(),
        4,
        "FakeBitbucket must ignore separate state=MERGED when q is present"
    );

    // Current connector places state="MERGED" inside `q`, omits separate `state=`, never fetches
    // non-merged PRs, and passes `bitbucket-merged-pr-approved`.
    fake.clear_requests();
    let collected = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert!(collected.failure.is_none());
    let reqs = fake.requests();
    assert!(
        reqs.iter().any(|r| {
            r.contains("/core-api/pullrequests?pagelen=50&q=")
                && !r.contains("state=MERGED")
                && r.contains("state%3D%22MERGED%22")
        }),
        "expected state=\"MERGED\" inside q without separate state=: {reqs:?}"
    );
    assert!(
        !reqs.iter().any(|r| r.contains("/pullrequests/102")
            || r.contains("/pullrequests/103")
            || r.contains("/pullrequests/104")),
        "non-merged PRs must not be fetched: {reqs:?}"
    );
    let check = find_checks(&collected.evaluated.results, MERGED_PR_APPROVED.id)
        .into_iter()
        .find(|c| c.collection().target.id == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(check.outcome(), Outcome::Passed);
    collected.evaluated.receipt.replay().unwrap();

    // Defensive client-side filter: even if an upstream response returns non-MERGED or state-less
    // PRs despite `q=state="MERGED"`, `merged_pull_requests` drops every PR whose state is not
    // `"MERGED"`.
    fake.bypass_pr_q_filter(true);
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({
            "values": [
                {"id": 101, "title": "Merged PR", "state": "MERGED", "updated_on": recent, "destination": {"branch": {"name": "main"}}},
                {"id": 102, "title": "Open PR", "state": "OPEN", "updated_on": recent, "destination": {"branch": {"name": "main"}}},
                {"id": 105, "title": "Missing state PR", "updated_on": recent, "destination": {"branch": {"name": "main"}}}
            ]
        })),
    );
    let listing = fake
        .client()
        .merged_pull_requests(
            &fake.token(),
            None,
            TEST_BB_WORKSPACE,
            "core-api",
            Some("main"),
            None,
            Some(now),
            Instant::now() + budget(),
        )
        .await;
    assert!(listing.failure.is_none());
    let ids: Vec<u64> = listing.items.iter().map(|pr| pr.id).collect();
    assert_eq!(ids, vec![101]);
}

#[tokio::test]
async fn carried_forward_emergency_pr_expires_to_failed_with_missing_or_unverified_retro_approval()
{
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    // Emergency PR #205 merged 8 days ago — past the 7-day retrospective approval window!
    let merged_at = now - TimeDelta::days(8);
    let opened_at = merged_at - TimeDelta::hours(1);

    let mut pr = base_pr(205, "[EMERGENCY] Bypass stuck deploy");
    pr.created_on = Some(opened_at);
    pr.updated_on = Some(merged_at);
    pr.participants.clear();
    pr.approvals.clear();
    pr.updates = vec![
        UpdateEvent {
            date: Some(opened_at),
            state: Some("OPEN".to_owned()),
            title: Some(pr.title_as_read.clone()),
            author_uuid: Some(USER_ANA_UUID.to_owned()),
            reason: None,
            source_commit: Some("aaaa1111".to_owned()),
            source_branch: Some("hotfix".to_owned()),
            destination_commit: Some("111111111111".to_owned()),
            destination_branch: Some("main".to_owned()),
        },
        UpdateEvent {
            date: Some(merged_at),
            state: Some("MERGED".to_owned()),
            title: Some(pr.title_as_read.clone()),
            author_uuid: Some(USER_ANA_UUID.to_owned()),
            reason: None,
            source_commit: Some("aaaa1111".to_owned()),
            source_branch: Some("hotfix".to_owned()),
            destination_commit: Some("111111111111".to_owned()),
            destination_branch: Some("main".to_owned()),
        },
    ];

    // Checkpoint is after PR #101 and PR #205 so Bitbucket returns 0 new PRs; PR #205 arrives
    // exclusively from `open_emergency_prs`.
    let make_ctx = |retro: Option<rules::RetrospectiveApprovalRecord>| {
        let mut ctx = base_context(now);
        ctx.pr_checkpoints.insert(
            REPO_CORE_UUID.to_ascii_lowercase(),
            ("main".to_owned(), now - TimeDelta::minutes(5)),
        );
        ctx.open_emergency_prs
            .insert(REPO_CORE_UUID.to_ascii_lowercase(), vec![pr.clone()]);
        if let Some(approval) = retro {
            ctx.retrospective_approvals.push(approval);
        }
        ctx
    };

    // (a) No retrospective approval once deadline passes -> Failed, cleared from open_emergency_prs.
    let run_missing = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        make_ctx(None),
        Instant::now() + budget(),
    )
    .await;
    let check_missing = find_checks(&run_missing.evaluated.results, MERGED_PR_APPROVED.id)
        .into_iter()
        .find(|c| c.collection().target.id == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(check_missing.outcome(), Outcome::Failed);
    assert!(run_missing.evaluated.open_emergency_prs.is_empty());
    run_missing.evaluated.receipt.replay().unwrap();
    assert_portable_replays(&run_missing.evaluated.results);

    // (b) Retrospective approval missing approver_bitbucket_uuid once deadline passes -> Failed!
    let run_no_uuid = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        make_ctx(Some(retro_approval(
            REPO_CORE_UUID,
            205,
            "member-ben",
            None,
            merged_at + TimeDelta::days(1),
        ))),
        Instant::now() + budget(),
    )
    .await;
    let check_no_uuid = find_checks(&run_no_uuid.evaluated.results, MERGED_PR_APPROVED.id)
        .into_iter()
        .find(|c| c.collection().target.id == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(check_no_uuid.outcome(), Outcome::Failed);
    assert!(run_no_uuid.evaluated.open_emergency_prs.is_empty());
    run_no_uuid.evaluated.receipt.replay().unwrap();
    assert_portable_replays(&run_no_uuid.evaluated.results);
}

#[tokio::test]
async fn email_lookup_resolves_approved_workspace_admins_without_hr_roster_and_service_account_emails()
 {
    let now = Utc::now();

    // (a) Without HR roster, `approved_workspace_admins` configured by email MUST still trigger
    // batched `q=user.email IN (...)` lookup and pass `bitbucket-workspace-admins-approved` (325-54).
    let fake_admins = FakeBitbucket::start().await;
    let mut ctx_admins = base_context(now);
    ctx_admins.hr_roster = hr_roster::Latest::None;
    ctx_admins.settings.workspace_admins = with_param(
        Settings::defaults(rules::WORKSPACE_ADMINS_PARAMETERS.parameters),
        &APPROVED_WORKSPACE_ADMINS,
        SettingValue::Names {
            names: vec![
                "ana@northwind.example".to_owned(),
                TEST_ACCOUNT_EMAIL.to_owned(),
            ],
        },
    );
    let run_admins = observe(
        &fake_admins.client(),
        Some(&fake_admins.token()),
        None,
        ctx_admins,
        Instant::now() + budget(),
    )
    .await;
    assert!(
        fake_admins
            .requests()
            .iter()
            .any(|r| r.contains("/members?pagelen=100&q=user.email")),
        "expected batched email lookup for approved_workspace_admins without HR roster: {:?}",
        fake_admins.requests()
    );
    let admin_check = find_checks(&run_admins.evaluated.results, WORKSPACE_ADMINS_APPROVED.id)[0];
    assert_eq!(
        admin_check.outcome(),
        Outcome::Passed,
        "email-based approved_workspace_admins must pass without HR roster: {}",
        admin_check.description()
    );
    run_admins.evaluated.receipt.replay().unwrap();
    assert_portable_replays(&run_admins.evaluated.results);

    // (b) If that email lookup fails while `approved_workspace_admins` relies on email entries,
    // the check fails closed to InsufficientEvidence rather than a false Failed.
    let fake_admin_err = FakeBitbucket::start().await;
    fake_admin_err.set_email_query_override(Some(Page::status(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": {"message": "temporary failure"}}),
    )));
    let mut ctx_admin_err = base_context(now);
    ctx_admin_err.hr_roster = hr_roster::Latest::None;
    ctx_admin_err.settings.workspace_admins = with_param(
        Settings::defaults(rules::WORKSPACE_ADMINS_PARAMETERS.parameters),
        &APPROVED_WORKSPACE_ADMINS,
        SettingValue::Names {
            names: vec![
                "ana@northwind.example".to_owned(),
                TEST_ACCOUNT_EMAIL.to_owned(),
            ],
        },
    );
    let run_admin_err = observe(
        &fake_admin_err.client(),
        Some(&fake_admin_err.token()),
        None,
        ctx_admin_err,
        Instant::now() + budget(),
    )
    .await;
    let admin_err_check = find_checks(
        &run_admin_err.evaluated.results,
        WORKSPACE_ADMINS_APPROVED.id,
    )[0];
    assert_eq!(admin_err_check.outcome(), Outcome::InsufficientEvidence);
    run_admin_err.evaluated.receipt.replay().unwrap();

    // (c) `approved_service_accounts` configured by email NOT present in the HR roster MUST be
    // unioned into the batched email lookup so the service account matches cleanly (325-54).
    let fake_svc = FakeBitbucket::start().await;
    let mut ctx_svc = base_context(now);
    ctx_svc.settings.accounts_linked = with_param(
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names {
            names: vec![TEST_ACCOUNT_EMAIL.to_owned()],
        },
    );
    let run_svc = observe(
        &fake_svc.client(),
        Some(&fake_svc.token()),
        None,
        ctx_svc,
        Instant::now() + budget(),
    )
    .await;
    let linked_check = find_checks(&run_svc.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(
        linked_check.outcome(),
        Outcome::Passed,
        "service account configured by email must resolve via batched lookup: {}",
        linked_check.description()
    );
    run_svc.evaluated.receipt.replay().unwrap();
    assert_portable_replays(&run_svc.evaluated.results);
}

#[tokio::test]
async fn initial_pr_lookback_branch_filter_and_pagination_dedup() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    let recent = (now - TimeDelta::hours(2)).to_rfc3339();
    let ancient = (now - TimeDelta::hours(INITIAL_PR_LOOKBACK_HOURS + 48)).to_rfc3339();

    // Seed PR #101 (recent, main, passing), PR #150 (older than INITIAL_PR_LOOKBACK_HOURS,
    // unapproved), and PR #151 (recent, develop, unapproved).
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "id": 101,
                    "title": "Add invoice pagination",
                    "state": "MERGED",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "main"}}
                },
                {
                    "id": 150,
                    "title": "Ancient unapproved change outside Run 1 lookback",
                    "state": "MERGED",
                    "updated_on": ancient,
                    "destination": {"branch": {"name": "main"}}
                },
                {
                    "id": 151,
                    "title": "Unapproved merge into develop",
                    "state": "MERGED",
                    "updated_on": recent,
                    "destination": {"branch": {"name": "develop"}}
                }
            ]
        })),
    );
    for (id, branch, when) in [(150u64, "main", &ancient), (151, "develop", &recent)] {
        fake.set(
            &format!("/2.0/repositories/northwind/core-api/pullrequests/{id}"),
            Page::ok(json!({
                "id": id,
                "title": format!("Excluded PR {id}"),
                "state": "MERGED",
                "author": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
                "destination": {"branch": {"name": branch}, "commit": {"hash": "111111111111"}},
                "merge_commit": {"hash": "eeeeeeeeeeee"},
                "created_on": when,
                "updated_on": when,
                "participants": []
            })),
        );
        fake.set(
            &format!("/2.0/repositories/northwind/core-api/pullrequests/{id}/activity?pagelen=50"),
            Page::ok(json!({"values": []})),
        );
    }

    // Run 1 (no checkpoint): bounded to `INITIAL_PR_LOOKBACK_HOURS` and `destination.branch.name="main"`.
    let run1 = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert!(run1.failure.is_none());
    let reqs = fake.requests();
    assert!(
        reqs.iter().any(|r| {
            r.contains("/core-api/pullrequests?pagelen=50&q=")
                && r.contains("destination.branch.name%3D%22main%22")
                && r.contains("updated_on+%3E%3D+")
        }),
        "Run 1 must bound updated_on >= and destination.branch.name=\"main\": {reqs:?}"
    );
    assert!(
        !reqs
            .iter()
            .any(|r| r.contains("/pullrequests/150") || r.contains("/pullrequests/151")),
        "PRs outside Run 1 lookback or on other branches must not be fetched: {reqs:?}"
    );
    assert_eq!(run1.evaluated.receipt.pull_request_receipts.len(), 1);
    assert_eq!(
        run1.evaluated.receipt.pull_request_receipts[0].pull_request_id,
        101
    );
    run1.evaluated.receipt.replay().unwrap();

    // Pagination drift dedup: PR #101 appearing on both page 1 and page 2 is deduplicated in
    // `schedule.rs` (only 1 detail fetch, 1 activity fetch, 1 receipt).
    let fake_dup = FakeBitbucket::start().await;
    let pr101 = json!({
        "id": 101,
        "title": "Add invoice pagination",
        "state": "MERGED",
        "updated_on": recent,
        "destination": {"branch": {"name": "main"}}
    });
    fake_dup.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({"values": [pr101.clone()]}))
            .then("/2.0/repositories/northwind/core-api/pullrequests?pagelen=50&page=2"),
    );
    fake_dup.set(
        "/2.0/repositories/northwind/core-api/pullrequests?pagelen=50&page=2",
        Page::ok(json!({"values": [pr101]})),
    );
    let run_dup = observe(
        &fake_dup.client(),
        Some(&fake_dup.token()),
        None,
        base_context(now),
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(
        fake_dup.hits("/2.0/repositories/northwind/core-api/pullrequests/101"),
        1,
        "duplicate PR across pagination pages must only fetch detail once"
    );
    assert_eq!(run_dup.evaluated.receipt.pull_request_receipts.len(), 1);
    run_dup.evaluated.receipt.replay().unwrap();

    // Defensive dedup inside `rules::merged_pr::evaluate_repository`.
    let dup_repo = RepositoryMergedPrInputs {
        repository_uuid: REPO_CORE_UUID.to_owned(),
        repository_full_name: "northwind/core-api".to_owned(),
        production_branch: Some("main".to_owned()),
        window_from: None,
        listing_failure: None,
        pull_requests: vec![base_pr(101, "Dup A"), base_pr(101, "Dup B")],
    };
    let (res, receipts, _) = rules::merged_pr::evaluate_repository(
        TEST_WORKSPACE_ID,
        &dup_repo,
        &northwind_settings().merged_pr,
        ts("2026-12-03T12:00:00Z"),
        ts("2026-12-03T12:00:00Z"),
    );
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(receipts.len(), 1);
    assert_portable_replays(std::slice::from_ref(&res));
}

#[tokio::test]
async fn classify_forbidden_headers_generic_dual_scope_fallback_and_malformed_hr_emails() {
    // 325-62: `classify_forbidden` checks X-Accepted-OAuth-Scopes against X-OAuth-Scopes even
    // when `expected_scope` is already present in `X-OAuth-Scopes`.
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(HEADER_OAUTH_SCOPES),
        HeaderValue::from_static(SCOPE_WORKSPACE_READ),
    );
    headers.insert(
        HeaderName::from_static(HEADER_ACCEPTED_OAUTH_SCOPES),
        HeaderValue::from_static("read:workspace:bitbucket, read:repository:bitbucket"),
    );
    let failure = classify_forbidden(&headers, b"{}", SCOPE_WORKSPACE_READ, true, true);
    assert_eq!(failure.error, SourceError::ScopeDenied);
    assert_eq!(
        failure.missing_scope.as_deref(),
        Some(SCOPE_REPOSITORY_READ)
    );

    // When `X-Accepted-OAuth-Scopes` is omitted, `expected_scope` is checked against granted scopes.
    let mut no_accepted = HeaderMap::new();
    no_accepted.insert(
        HeaderName::from_static(HEADER_OAUTH_SCOPES),
        HeaderValue::from_static(SCOPE_WORKSPACE_READ),
    );
    let missing_expected =
        classify_forbidden(&no_accepted, b"{}", SCOPE_REPOSITORY_READ, true, false);
    assert_eq!(missing_expected.error, SourceError::ScopeDenied);
    assert_eq!(
        missing_expected.missing_scope.as_deref(),
        Some(SCOPE_REPOSITORY_READ)
    );

    // 325-63: Generic 403 dual-scope fallback on `/permissions/repositories` (no scope headers,
    // no `detail.required`, no admin wording).
    let fake_generic = FakeBitbucket::start().await;
    fake_generic.set(
        "/2.0/workspaces/northwind/permissions/repositories?pagelen=100",
        Page::status(
            StatusCode::FORBIDDEN,
            json!({"error": {"message": "Forbidden"}}),
        ),
    );
    let f_ws = fake_generic
        .client()
        .repository_permissions(
            &fake_generic.token(),
            None,
            TEST_BB_WORKSPACE,
            false,
            false,
            Instant::now() + budget(),
        )
        .await
        .failure
        .unwrap();
    assert_eq!(f_ws.error, SourceError::ScopeDenied);
    assert_eq!(f_ws.missing_scope.as_deref(), Some(SCOPE_WORKSPACE_READ));

    let f_repo = fake_generic
        .client()
        .repository_permissions(
            &fake_generic.token(),
            None,
            TEST_BB_WORKSPACE,
            true,
            false,
            Instant::now() + budget(),
        )
        .await
        .failure
        .unwrap();
    assert_eq!(f_repo.error, SourceError::ScopeDenied);
    assert_eq!(f_repo.missing_scope.as_deref(), Some(SCOPE_REPOSITORY_READ));

    let f_admin = fake_generic
        .client()
        .repository_permissions(
            &fake_generic.token(),
            None,
            TEST_BB_WORKSPACE,
            true,
            true,
            Instant::now() + budget(),
        )
        .await
        .failure
        .unwrap();
    assert_eq!(f_admin.error, SourceError::WorkspaceAdminRequired);

    // 325-62: HR roster containing ONLY malformed emails produces InsufficientEvidence (not Failed).
    let fake_hr = FakeBitbucket::start().await;
    let now = Utc::now();
    let mut ctx_hr = base_context(now);
    let mut bad_roster = northwind_hr_roster(now);
    for person in &mut bad_roster.roster.people {
        person.work_email = Some("not-an-email".to_owned());
    }
    ctx_hr.hr_roster = hr_roster::Latest::One(bad_roster);
    let run_hr = observe(
        &fake_hr.client(),
        Some(&fake_hr.token()),
        None,
        ctx_hr,
        Instant::now() + budget(),
    )
    .await;
    let linked = find_checks(&run_hr.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(
        linked.outcome(),
        Outcome::InsufficientEvidence,
        "malformed-only HR emails must yield InsufficientEvidence, not Failed: {}",
        linked.description()
    );
    run_hr.evaluated.receipt.replay().unwrap();
    assert_portable_replays(&run_hr.evaluated.results);
}

#[test]
fn pullrequest_scope_discloses_comment_capability_with_get_only_usage() {
    let (_, pr_purpose) = SCOPE_PURPOSES
        .iter()
        .find(|(scope, _)| *scope == SCOPE_PULLREQUEST_READ)
        .expect("read:pullrequest:bitbucket must appear in SCOPE_PURPOSES");
    assert!(
        pr_purpose.to_ascii_lowercase().contains("comment"),
        "read:pullrequest:bitbucket must disclose PR-comment capability: {pr_purpose}"
    );
    assert!(
        pr_purpose.contains("GET"),
        "read:pullrequest:bitbucket must disclose GET-only usage: {pr_purpose}"
    );

    let scope_denied =
        rules::merged_pr::describe_failure(&CallFailure::of(SourceError::ScopeDenied));
    assert!(
        !scope_denied.to_ascii_lowercase().contains("read-only"),
        "generic scope denial must not call all Bitbucket scopes read-only: {scope_denied}"
    );

    let (_, ws_purpose) = SCOPE_PURPOSES
        .iter()
        .find(|(scope, _)| *scope == SCOPE_WORKSPACE_READ)
        .expect("read:workspace:bitbucket must appear in SCOPE_PURPOSES");
    assert!(ws_purpose.contains("dedicated Atlassian account"));
    assert!(!ws_purpose.to_ascii_lowercase().contains("service account"));

    let admin_required =
        rules::merged_pr::describe_failure(&CallFailure::of(SourceError::WorkspaceAdminRequired));
    assert!(admin_required.contains("dedicated Atlassian account"));
    assert!(
        !admin_required
            .to_ascii_lowercase()
            .contains("service account")
    );
}

#[test]
fn members_2fa_catalog_points_to_personal_bitbucket_settings_and_discloses_scope() {
    let entry = CATALOG
        .iter()
        .find(|rule| rule.rule.id == MEMBERS_2FA.id)
        .expect("bitbucket-members-2fa must exist in CATALOG");

    assert!(entry.how_to_fix.contains("Personal Bitbucket settings"));
    assert!(entry.how_to_fix.contains("Security"));
    assert!(entry.how_to_fix.contains("Two-step verification"));
    assert!(
        !entry
            .how_to_fix
            .to_ascii_lowercase()
            .contains("atlassian account security settings"),
        "how_to_fix must not point to Atlassian account security settings: {}",
        entry.how_to_fix
    );
    assert!(
        !entry
            .how_to_fix
            .to_ascii_lowercase()
            .contains("service account"),
        "how_to_fix must refer to a dedicated Atlassian account: {}",
        entry.how_to_fix
    );

    assert!(entry.rule.statement.contains("has_2fa_enabled"));
    assert!(entry.rule.statement.contains("Atlassian"));
    assert!(entry.versions[0].checks.contains("has_2fa_enabled"));
    assert!(entry.versions[0].checks.contains("Atlassian"));
    assert!(
        !entry.versions[0]
            .checks
            .to_ascii_lowercase()
            .contains("service account")
    );
    assert!(
        !entry.versions[0]
            .insufficient_when
            .to_ascii_lowercase()
            .contains("service account")
    );
}

#[test]
fn workspace_2fa_and_admin_catalog_use_accurate_scope_and_access_management_paths() {
    let ws_2fa = CATALOG
        .iter()
        .find(|rule| rule.rule.id == WORKSPACE_2FA_REQUIRED.id)
        .expect("bitbucket-workspace-2fa-required must exist in CATALOG");

    assert!(
        ws_2fa
            .rule
            .statement
            .to_ascii_lowercase()
            .contains("private")
    );
    assert!(ws_2fa.rule.statement.contains("Git data"));
    assert!(
        ws_2fa
            .rule
            .statement
            .contains("Require two-step verification")
    );
    assert!(
        !ws_2fa
            .rule
            .statement
            .contains("Required two-step verification")
    );
    assert!(ws_2fa.versions[0].checks.contains("Access Management"));
    assert!(ws_2fa.versions[0].checks.contains("Access controls"));
    assert!(
        ws_2fa.versions[0]
            .checks
            .contains("Require two-step verification")
    );
    assert!(
        !ws_2fa.versions[0]
            .checks
            .contains("Workspace settings -> Access controls")
    );
    assert!(ws_2fa.how_to_fix.contains("Require two-step verification"));
    assert!(!ws_2fa.how_to_fix.contains("Required two-step verification"));
    assert!(ws_2fa.how_to_fix.contains("Workspace settings"));
    assert!(ws_2fa.how_to_fix.contains("Access Management"));
    assert!(ws_2fa.how_to_fix.contains("Access controls"));
    assert!(
        !ws_2fa
            .how_to_fix
            .contains("Workspace settings -> Access controls")
    );

    let ws_admins = CATALOG
        .iter()
        .find(|rule| rule.rule.id == WORKSPACE_ADMINS_APPROVED.id)
        .expect("bitbucket-workspace-admins-approved must exist in CATALOG");

    assert!(ws_admins.how_to_fix.contains("Workspace settings"));
    assert!(ws_admins.how_to_fix.contains("Access management"));
    assert!(ws_admins.how_to_fix.contains("User groups"));
    assert!(
        !ws_admins
            .how_to_fix
            .contains("Workspace settings -> User groups")
    );
    assert!(
        !ws_admins.versions[0]
            .insufficient_when
            .to_ascii_lowercase()
            .contains("service account")
    );
}

#[tokio::test]
async fn observe_looks_up_conflicting_hr_emails_and_classifies_unmatched_members() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    let alice_uuid = "{eeee0011-0000-0000-0000-000000000011}";
    let rogue_uuid = "{eeee0012-0000-0000-0000-000000000012}";
    fake.set_members(
        TEST_BB_WORKSPACE,
        vec![
            FakeMember {
                uuid: alice_uuid.to_owned(),
                account_id: "acct-alice".to_owned(),
                display_name: "Alice Conflict".to_owned(),
                email: Some("alice@northwind.example".to_owned()),
            },
            FakeMember {
                uuid: rogue_uuid.to_owned(),
                account_id: "acct-rogue".to_owned(),
                display_name: "Rogue Member".to_owned(),
                email: None,
            },
        ],
    );

    let mk_person = |id: &str, status: hr_roster::Status, email: &str| hr_roster::Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: NaiveDate::from_ymd_opt(2024, 1, 1),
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
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-alice",
                    hr_roster::Status::Active,
                    "alice@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            hr_roster::Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-alice",
                    hr_roster::Status::NotStarted,
                    "alice@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);

    let mut ctx = base_context(now);
    ctx.hr_roster = composed;
    // Putting Alice's UUID in `approved_service_accounts` must NOT bypass ConflictingHr once
    // batched `q=user.email IN (...)` resolves her email from `roster.conflicts`.
    ctx.settings.accounts_linked = with_param(
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names {
            names: vec![alice_uuid.to_owned()],
        },
    );

    let run = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ctx,
        Instant::now() + budget(),
    )
    .await;
    assert!(run.failure.is_none());

    let queried_alice = fake.requests().into_iter().any(|req| {
        req.contains("/members?")
            && req.contains("q=user.email")
            && (req.contains("alice%40northwind.example")
                || req.contains("alice@northwind.example"))
    });
    assert!(
        queried_alice,
        "batched email lookup must include emails from roster.conflicts"
    );

    let check = find_checks(&run.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(check.outcome(), Outcome::Failed);
    let judged = serde_json::to_value(check).unwrap()["judged"].clone();
    assert_eq!(judged["emailLookupComplete"], true, "{judged}");
    assert_eq!(judged["hrConflictMemberCount"], 1, "{judged}");
    assert_eq!(judged["serviceAccountCount"], 0, "{judged}");
    assert_eq!(judged["unmatchedCount"], 1, "{judged}");
    assert_eq!(judged["noEmailCount"], 0, "{judged}");
    run.evaluated.receipt.replay().unwrap();
    assert_portable_replays(std::slice::from_ref(check));
}

#[tokio::test]
async fn oversized_forbidden_body_preserves_scope_classification() {
    let fake = FakeBitbucket::start().await;
    fake.set(
        &format!("/2.0/repositories/{TEST_BB_WORKSPACE}?pagelen=100"),
        Page::status(
            StatusCode::FORBIDDEN,
            json!({
                "type": "error",
                "error": { "message": "x".repeat(256) }
            }),
        )
        .header(HEADER_OAUTH_SCOPES, "workspace"),
    );

    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(32), async {
        let listing = fake
            .client()
            .repositories(
                &fake.token(),
                None,
                TEST_BB_WORKSPACE,
                Instant::now() + budget(),
            )
            .await;
        let failure = listing.failure.expect("expected 403 classification");
        assert_eq!(failure.error, SourceError::ScopeDenied);
        assert_eq!(
            failure.missing_scope.as_deref(),
            Some(SCOPE_REPOSITORY_READ)
        );
    })
    .await;
}
