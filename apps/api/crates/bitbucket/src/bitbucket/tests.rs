//! Comprehensive unit tests for the Bitbucket Cloud connector (IAN-217).

use std::{
    io,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use chrono::{DateTime, Days, Utc};
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    RunFailure, TokenSeal,
    client::{
        AccountRef, ApiToken, ApprovalEvent, CallFailure, ParticipantRecord, SourceError,
        UpdateEvent, validate_api_base_url,
    },
    constants::{API_ORIGIN, SCOPE_PULLREQUEST_READ, SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ},
    fixture_seal,
    rules::{
        self, ACCOUNTS_LINKED_TO_PEOPLE, APPROVALS_REQUIRED_TO_MERGE, APPROVED_PUBLIC_REPOSITORIES,
        APPROVED_SERVICE_ACCOUNTS, APPROVED_WORKSPACE_ADMINS, EMERGENCY_TITLE_MARKER,
        IN_SCOPE_REPOSITORIES_COVERED, JUDGES, MANUAL_EVIDENCE_PERIOD_DAYS, MEMBERS_2FA,
        MERGED_PR_APPROVED, NotCoveredChange, PRODUCTION_BRANCH_RESTRICTED, PullRequestObserved,
        REPOSITORY_VISIBILITY_APPROVED, RETROSPECTIVE_WINDOW_DAYS, RULES, ReplayError,
        RepositoryDecision, RepositoryMergedPrInputs, StoredRepositoryDecision,
        WORKSPACE_2FA_REQUIRED, WORKSPACE_ADMINS_APPROVED,
    },
    schedule::{ObservationContext, budget, observe},
    test_support::{
        FakeBitbucket, Page, REPO_CORE_UUID, REPO_DOCS_UUID, TEST_ACCOUNT_EMAIL, TEST_BB_WORKSPACE,
        TEST_TOKEN, TEST_WORKSPACE_ID, USER_ANA_UUID, USER_BEN_UUID, USER_BOT_UUID, USER_CLEO_UUID,
        northwind_hr_roster, northwind_manual_evidence, northwind_settings,
        northwind_stored_repositories, retro_approval, with_param,
    },
};
use crate::{
    connector_contract::{CheckResult, Outcome, health::HealthState, portable},
    server_secret::EncryptionSecret,
    test_settings::{Settings, Value as SettingValue},
};

fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

fn find_checks<'a>(results: &'a [CheckResult], rule_id: &str) -> Vec<&'a CheckResult> {
    results
        .iter()
        .filter(|result| result.collection().rule.id == rule_id)
        .collect()
}

fn assert_portable_replays(results: &[CheckResult]) {
    for result in results {
        let bundle = portable::export(TEST_WORKSPACE_ID, result).unwrap();
        let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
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
    let context = ObservationContext {
        workspace_id: TEST_WORKSPACE_ID.to_owned(),
        bb_workspace: TEST_BB_WORKSPACE.to_owned(),
        stored_repositories: northwind_stored_repositories(),
        retrospective_approvals: Vec::new(),
        manual_evidence: northwind_manual_evidence(now.date_naive(), now),
        hr_roster: Some(northwind_hr_roster(now)),
        settings: northwind_settings(),
    };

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
// 2. All acceptance cases for `bitbucket-merged-pr-approved`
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
        listing_failure: None,
        pull_requests: vec![pr],
    };
    let (mut results, mut receipts) =
        rules::merged_pr::evaluate_repository(&repo, settings, evaluated_at, evaluated_at);
    assert_eq!(results.len(), 1);
    assert_eq!(receipts.len(), 1);
    assert_portable_replays(&results);
    (results.pop().unwrap(), receipts.pop().unwrap())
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
    let (res, _) = eval_single_pr(pr_before, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        res.description()
            .contains("before its last source commit change")
    );

    // 3. Author-only approval -> Failed
    let mut pr_author_only = base_pr(3, "Self approved PR");
    pr_author_only.participants[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    pr_author_only.approvals[0].user_uuid = Some(USER_ANA_UUID.to_owned());
    let (res, _) = eval_single_pr(pr_author_only, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(res.description().contains("only by its own author"));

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
    let (res, _) = eval_single_pr(pr_changes_req, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(res.description().contains("changes were requested"));

    // 5. Withdrawn approval (in /activity approvals, approved=false in participants) -> Failed
    let mut pr_withdrawn = base_pr(5, "Approval withdrawn before merge");
    pr_withdrawn.participants[0].approved = false;
    pr_withdrawn.participants[0].state = None;
    let (res, _) = eval_single_pr(pr_withdrawn, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        res.description()
            .contains("no longer active in participants")
    );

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
    let (res, _) = eval_single_pr(pr_emerg.clone(), &settings, eval_past_window);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        res.description()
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

    // 10. Emergency change with late retrospective approval (after deadline) -> Failed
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

    // 11. Unreadable/missing participants -> InsufficientEvidence
    let mut pr_no_participants = base_pr(7, "Missing participants");
    pr_no_participants.participants_complete = false;
    pr_no_participants.participants.clear();
    let (res, _) = eval_single_pr(pr_no_participants, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);

    // 12. Truncated/unreadable activity log -> InsufficientEvidence
    let mut pr_partial_activity = base_pr(8, "Truncated activity");
    pr_partial_activity.activity_complete = false;
    pr_partial_activity.activity_failure = Some(CallFailure::of(SourceError::PaginationGap));
    let (res, _) = eval_single_pr(pr_partial_activity, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);

    // 13. PR with NO source commit on its update events -> InsufficientEvidence
    let mut pr_no_source_commit = base_pr(9, "Missing source commit on updates");
    pr_no_source_commit.updates[1].source_commit = None;
    let (res, _) = eval_single_pr(pr_no_source_commit, &settings, eval_inside_window);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(res.description().contains("missing source commit"));

    // 14. Unset emergency title marker or retrospective window -> InsufficientEvidence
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
    // Test each of the 3 manual rules: pass, fail, expired, missing, unset.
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
        // Pass
        let pass = rules::manual::evaluate_manual_rule(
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

        // Fail
        let mut failed_rec = records[rec_idx].clone();
        failed_rec.outcome = Outcome::Failed;
        let fail = rules::manual::evaluate_manual_rule(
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

        // Expired -> InsufficientEvidence
        let mut expired_rec = records[rec_idx].clone();
        expired_rec.evidence_date = today.checked_sub_days(Days::new(31)).unwrap();
        let expired = rules::manual::evaluate_manual_rule(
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

        // Missing -> InsufficientEvidence
        let missing = rules::manual::evaluate_manual_rule(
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

        // Unset validity period -> InsufficientEvidence
        let unset_res = rules::manual::evaluate_manual_rule(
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

        assert_portable_replays(&[pass, fail, expired, missing, unset_res]);
    }

    // Wrong production branch on repo manual evidence -> InsufficientEvidence
    records[0].production_branch = Some("develop".to_owned());
    let wrong_branch = rules::manual::evaluate_manual_rule(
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
async fn members_2fa_and_workspace_admins_fail_and_report_non_admin_403() {
    // Case A: Non-admin service account -> 403 WorkspaceAdminRequired -> InsufficientEvidence naming reason
    let fake = FakeBitbucket::start().await;
    fake.set_workspace_admin(false);
    let now = Utc::now();
    let collected = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
        Instant::now() + budget(),
    )
    .await;
    let mfa = find_checks(&collected.evaluated.results, MEMBERS_2FA.id)[0];
    assert_eq!(mfa.outcome(), Outcome::InsufficientEvidence);
    assert!(mfa.description().contains("workspace administrator"));

    let admins = find_checks(&collected.evaluated.results, WORKSPACE_ADMINS_APPROVED.id)[0];
    assert_eq!(admins.outcome(), Outcome::InsufficientEvidence);
    assert!(admins.description().contains("workspace administrator"));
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
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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
}

#[tokio::test]
async fn accounts_linked_handles_no_hr_roster_leaver_unmatched_and_missing_email() {
    let now = Utc::now();

    // 1. No HR connector / roster -> InsufficientEvidence explaining why
    let fake = FakeBitbucket::start().await;
    let no_hr = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: None,
            settings: northwind_settings(),
        },
        Instant::now() + budget(),
    )
    .await;
    let check = find_checks(&no_hr.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(check.description().contains("No HR people source"));
    no_hr.evaluated.receipt.replay().unwrap();

    // 2. Leaver still in Bitbucket workspace -> Failed (even when approved_service_accounts is unset!)
    let fake_leaver = FakeBitbucket::start().await;
    fake_leaver.set(
        "/2.0/workspaces/northwind/members?pagelen=100&fields=%2Bvalues.user.email",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva", "email": "ana@northwind.example"}},
                {"user": {"uuid": USER_CLEO_UUID, "display_name": "Cleo Ng", "email": "cleo@northwind.example"}}
            ]
        })),
    );
    let mut unset_service_settings = northwind_settings();
    unset_service_settings.accounts_linked =
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters);
    let leaver_run = observe(
        &fake_leaver.client(),
        Some(&fake_leaver.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: unset_service_settings,
        },
        Instant::now() + budget(),
    )
    .await;
    let leaver_check = find_checks(&leaver_run.evaluated.results, ACCOUNTS_LINKED_TO_PEOPLE.id)[0];
    assert_eq!(leaver_check.outcome(), Outcome::Failed);
    leaver_run.evaluated.receipt.replay().unwrap();

    // 3. Unmatched account when approved_service_accounts is confirmed empty (State::None) -> Failed
    let mut empty_service = northwind_settings();
    empty_service.accounts_linked = with_param(
        Settings::defaults(rules::ACCOUNTS_LINKED_PARAMETERS.parameters),
        &APPROVED_SERVICE_ACCOUNTS,
        SettingValue::Names { names: Vec::new() },
    );
    let unmatched_run = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: empty_service,
        },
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

    // 4. Incomplete HR roster -> InsufficientEvidence
    let mut incomplete_hr = northwind_hr_roster(now);
    incomplete_hr.roster.complete = false;
    let incomplete_run = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(incomplete_hr),
            settings: northwind_settings(),
        },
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

    // 5. Email expansion rejected (403) falls back to plain /members (no email) -> InsufficientEvidence
    let fake_no_email = FakeBitbucket::start().await;
    fake_no_email.set(
        "/2.0/workspaces/northwind/members?pagelen=100&fields=%2Bvalues.user.email",
        Page::status(
            StatusCode::FORBIDDEN,
            json!({"error": {"message": "Email expansion requires admin"}}),
        ),
    );
    fake_no_email.set(
        "/2.0/workspaces/northwind/members?pagelen=100",
        Page::ok(json!({
            "values": [
                {"user": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"}}
            ]
        })),
    );
    let no_email_run = observe(
        &fake_no_email.client(),
        Some(&fake_no_email.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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
    no_email_run.evaluated.receipt.replay().unwrap();
}

#[tokio::test]
async fn visibility_and_in_scope_coverage_cover_fail_not_listed_undecided_renamed_and_truncated() {
    let fake = FakeBitbucket::start().await;
    let now = Utc::now();

    // 1. Public repo with unset list -> InsufficientEvidence; private repo still Passes!
    let mut settings = northwind_settings();
    settings.repository_visibility =
        Settings::defaults(rules::REPOSITORY_VISIBILITY_PARAMETERS.parameters);
    let run_unset = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings,
        },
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

    // 2. Public repo with confirmed empty approved list -> Failed
    let mut settings_empty = northwind_settings();
    settings_empty.repository_visibility = with_param(
        Settings::defaults(rules::REPOSITORY_VISIBILITY_PARAMETERS.parameters),
        &APPROVED_PUBLIC_REPOSITORIES,
        SettingValue::Names { names: Vec::new() },
    );
    let run_fail_vis = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: settings_empty,
        },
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

    // 3. In-scope coverage: missing selected repo ("not listed for this token"), undecided repo,
    //    and renamed selected repo -> Failed with exact `not_covered` entries!
    let mut stored = northwind_stored_repositories();
    stored[0].decided_name = Some("northwind/legacy-core-api".to_owned()); // renamed
    stored.pop(); // remove sandbox decision -> now undecided!
    stored.push(StoredRepositoryDecision {
        repository_uuid: "{44444444-4444-4444-4444-444444444444}".to_owned(),
        slug: "payments".to_owned(),
        full_name: "northwind/payments".to_owned(),
        main_branch: Some("main".to_owned()),
        production_branch: Some("main".to_owned()),
        is_private: true,
        accessible: true,
        decision: Some(RepositoryDecision::Selected),
        decided_name: Some("northwind/payments".to_owned()),
        out_of_scope_reason: None,
    });
    let run_cov = observe(
        &fake.client(),
        Some(&fake.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: stored,
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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

    // 4. Repository listing cut short on page 2 -> InsufficientEvidence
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
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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
// 5. Provider error classification (401 != 403 missing scope != 429 rate limit)
// ============================================================================

#[tokio::test]
async fn classifies_401_403_missing_scope_and_429_rate_limit_distinctly() {
    let now = Utc::now();

    // 401: Expired/invalid API token
    let fake_401 = FakeBitbucket::start().await;
    fake_401.refuse_token();
    let run_401 = observe(
        &fake_401.client(),
        Some(&fake_401.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: Vec::new(),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
        Instant::now() + budget(),
    )
    .await;
    assert_eq!(run_401.failure, Some(RunFailure::TokenRefused));
    assert_eq!(run_401.health.state, HealthState::Revoked);

    // 403: Missing read:pullrequest:bitbucket scope (names exact missing scope!)
    let fake_403 = FakeBitbucket::start().await;
    fake_403.revoke_scope(SCOPE_PULLREQUEST_READ);
    let run_403 = observe(
        &fake_403.client(),
        Some(&fake_403.token()),
        None,
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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

    // 403: Missing read:repository:bitbucket and read:workspace:bitbucket scopes
    let fake_repo_scope = FakeBitbucket::start().await;
    fake_repo_scope.revoke_scope(SCOPE_REPOSITORY_READ);
    let repos = fake_repo_scope
        .client()
        .repositories(
            &fake_repo_scope.token(),
            None,
            TEST_BB_WORKSPACE,
            Instant::now() + budget(),
        )
        .await;
    let repo_fail = repos.failure.unwrap();
    assert_eq!(repo_fail.error, SourceError::ScopeDenied);
    assert_eq!(
        repo_fail.missing_scope.as_deref(),
        Some(SCOPE_REPOSITORY_READ)
    );

    let fake_ws_scope = FakeBitbucket::start().await;
    fake_ws_scope.revoke_scope(SCOPE_WORKSPACE_READ);
    let ws_err = fake_ws_scope
        .client()
        .workspace(
            &fake_ws_scope.token(),
            None,
            TEST_BB_WORKSPACE,
            Instant::now() + budget(),
        )
        .await
        .unwrap_err();
    assert_eq!(ws_err.error, SourceError::ScopeDenied);
    assert_eq!(ws_err.missing_scope.as_deref(), Some(SCOPE_WORKSPACE_READ));

    // 429: Rate limit with X-RateLimit-* headers and Retry-After
    let fake_429 = FakeBitbucket::start().await;
    fake_429.rate_limit(
        "/2.0/repositories/northwind?pagelen=100",
        "1000",
        "repositories",
        true,
        120,
    );
    let rl_listing = fake_429
        .client()
        .repositories(
            &fake_429.token(),
            None,
            TEST_BB_WORKSPACE,
            Instant::now() + budget(),
        )
        .await;
    let rl_fail = rl_listing.failure.unwrap();
    assert_eq!(rl_fail.error, SourceError::RateLimited);
    let rl_info = rl_fail.rate_limit.unwrap();
    assert_eq!(rl_info.limit.as_deref(), Some("1000"));
    assert_eq!(rl_info.resource.as_deref(), Some("repositories"));
    assert_eq!(rl_info.near_limit, Some(true));
    assert_eq!(rl_info.retry_after_seconds, Some(120));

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

// ============================================================================
// 6. Zero token / secret leaks across logs, Debug, receipts, checks & bundles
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
        ObservationContext {
            workspace_id: TEST_WORKSPACE_ID.to_owned(),
            bb_workspace: TEST_BB_WORKSPACE.to_owned(),
            stored_repositories: northwind_stored_repositories(),
            retrospective_approvals: Vec::new(),
            manual_evidence: northwind_manual_evidence(now.date_naive(), now),
            hr_roster: Some(northwind_hr_roster(now)),
            settings: northwind_settings(),
        },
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
// 7. TokenSeal, SSRF validation, normalization, and checked arithmetic
// ============================================================================

#[test]
fn token_seal_binds_workspace_and_bb_workspace_and_ssrf_blocks_untrusted_origins() {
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

    // Parameter normalization trims, deduplicates, sorts, and lowercases case-insensitive lists.
    let normalized = APPROVED_WORKSPACE_ADMINS.normalized(SettingValue::Names {
        names: vec![
            "  Ana Silva ".to_owned(),
            "ana silva".to_owned(),
            "Ben Park".to_owned(),
        ],
    });
    assert_eq!(
        normalized,
        SettingValue::Names {
            names: vec!["ana silva".to_owned(), "ben park".to_owned()]
        }
    );
}
