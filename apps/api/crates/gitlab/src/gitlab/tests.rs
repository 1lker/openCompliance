//! Comprehensive unit, synthetic-fixture, TLS, replay, and DB-backed tests for the GitLab
//! connector (IAN-68).

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    client::{
        AccessToken, ConfigError, GitLabActor, GitLabApprovalRule, GitLabClient,
        GitLabProjectApprovals, GitLabProtectedBranchRef, Listing, SourceError,
    },
    fixture_seal,
    routes::{self, ConnectRequest},
    rules::{
        self, APPROVAL_RULE_ON_PRODUCTION_BRANCH, APPROVAL_RULE_PARAMETERS,
        APPROVALS_RESET_ON_PUSH, AUTHOR_AND_COMMITTERS_CANNOT_APPROVE, ApprovalRuleReading,
        EMERGENCY_LABEL, JUDGES, MERGED_MR_APPROVED, MERGED_MR_PARAMETERS, MergedMrWindowReading,
        MrApprovalReceipt, MrReceipt, PLAN_UNAVAILABLE_DETAIL, ProjectApprovalsReading,
        REQUIRED_APPROVALS_RANGE, RETROSPECTIVE_APPROVAL_DAYS, RULES, RetrospectiveApprovalReceipt,
    },
    store::{self, ConnectInput, ExplicitWindow, RunError, Trigger},
    test_support::{FakeGitLab, FakePage, FakeTlsGitLab},
};
use crate::{
    access,
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    test_settings::{Settings, Value as SettingValue},
};

fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

fn actor(id: u64, username: &str, name: &str) -> GitLabActor {
    GitLabActor {
        id,
        username: username.to_owned(),
        name: name.to_owned(),
    }
}

fn base_mr() -> MrReceipt {
    MrReceipt {
        project_id: 101,
        mr_iid: 17,
        target_branch: "main".to_owned(),
        author: actor(10, "alice", "Alice Author"),
        merge_user: Some(actor(20, "bob", "Bob Reviewer")),
        head_sha: "abc123head".to_owned(),
        merge_commit_sha: Some("merge999sha".to_owned()),
        merged_at: ts("2026-12-01T12:00:00Z"),
        newest_commit_sha: Some("abc123head".to_owned()),
        newest_commit_at: Some(ts("2026-12-01T10:00:00Z")),
        labels: Vec::new(),
        approvals_required: Some(1),
        approvals_left: Some(0),
        approvers: vec![MrApprovalReceipt {
            user: actor(20, "bob", "Bob Reviewer"),
            approved_at: Some(ts("2026-12-01T11:00:00Z")),
            approved_commit_sha: Some("abc123head".to_owned()),
            dismissed_or_reset: false,
        }],
        approval_rules_overwritten: Some(false),
        approvals_error: None,
        commits_error: None,
        observed_at: ts("2026-12-01T13:00:00Z"),
        retrospective_approval: None,
    }
}

fn base_window(mrs: Vec<MrReceipt>) -> MergedMrWindowReading {
    MergedMrWindowReading {
        project_id: 101,
        project_path: "northwind/platform-api".to_owned(),
        production_branch: "main".to_owned(),
        window_from: ts("2026-12-01T00:00:00Z"),
        window_until: ts("2026-12-02T00:00:00Z"),
        started_at: ts("2026-12-02T00:05:00Z"),
        finished_at: ts("2026-12-02T00:06:00Z"),
        project_error: None,
        listing_error: None,
        project_reset_approvals_on_push: Some(true),
        project_disable_committers_approval: Some(true),
        merge_requests: mrs,
    }
}

fn assert_replays(result: &CheckResult, expected: Outcome) -> portable::Bundle {
    assert_eq!(result.outcome(), expected);
    let bundle = portable::export("northwind", result).unwrap();
    let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, expected);
    bundle
}

#[test]
fn merged_mr_independent_approval_on_head_passes_and_replays_deterministically() {
    let reading = base_window(vec![base_mr()]);
    let settings = Settings::defaults(&MERGED_MR_PARAMETERS);
    let result = rules::evaluate_merged_mr_approved(&reading, settings);

    let bundle = assert_replays(&result, Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(result.collection().rule.id, MERGED_MR_APPROVED.id);

    // Receipt carries required audit fields for deterministic offline replay.
    let record_json = serde_json::to_string(&bundle.record).unwrap();
    for expected in [
        "101",
        "17",
        "alice",
        "bob",
        "abc123head",
        "merge999sha",
        "2026-12-01T12:00:00Z",
        "2026-12-01T13:00:00Z",
    ] {
        assert!(
            record_json.contains(expected),
            "receipt missing expected field {expected}: {record_json}"
        );
    }

    // Tampering with the recorded outcome breaks deterministic replay.
    let mut tampered = bundle;
    tampered.record["outcome"] = json!("failed");
    assert!(tampered.replay_judged(RULES, &JUDGES).is_err());
}

#[test]
fn merged_mr_self_approval_fails() {
    let mut mr = base_mr();
    mr.approvers = vec![MrApprovalReceipt {
        user: actor(10, "alice", "Alice Author"),
        approved_at: Some(ts("2026-12-01T11:00:00Z")),
        approved_commit_sha: Some("abc123head".to_owned()),
        dismissed_or_reset: false,
    }];
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&result, Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.detail.contains("self-approval"))
    );
}

#[test]
fn merged_mr_approval_before_later_push_fails() {
    let mut mr = base_mr();
    // Approved at 09:00, then new commit pushed at 10:00 before merge at 12:00.
    mr.approvers[0].approved_at = Some(ts("2026-12-01T09:00:00Z"));
    mr.approvers[0].approved_commit_sha = None;
    mr.newest_commit_at = Some(ts("2026-12-01T10:00:00Z"));
    let mut reading = base_window(vec![mr]);
    reading.project_reset_approvals_on_push = Some(false);

    let result =
        rules::evaluate_merged_mr_approved(&reading, Settings::defaults(&MERGED_MR_PARAMETERS));
    assert_replays(&result, Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.detail.contains("before a later push"))
    );
}

#[test]
fn merged_mr_approval_given_to_older_commit_sha_fails() {
    let mut mr = base_mr();
    mr.approvers[0].approved_commit_sha = Some("older000sha".to_owned());
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&result, Outcome::Failed);
}

#[test]
fn merged_mr_dismissed_or_reset_approval_fails() {
    let mut mr = base_mr();
    mr.approvers[0].dismissed_or_reset = true;
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&result, Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.detail.contains("dismissed or reset"))
    );
}

#[test]
fn merged_mr_bypassed_approvals_fails() {
    let mut mr_no_approvers = base_mr();
    mr_no_approvers.approvers.clear();
    mr_no_approvers.approvals_left = Some(1);
    mr_no_approvers.approval_rules_overwritten = Some(true);
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![mr_no_approvers]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_replays(&result, Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.detail.contains("bypassed"))
    );
}

#[test]
fn merged_mr_emergency_label_lifecycle_and_unset_settings() {
    let mut emergency_mr = base_mr();
    emergency_mr.approvers.clear();
    emergency_mr.approvals_left = Some(0);
    emergency_mr.labels = vec!["emergency".to_owned()];
    emergency_mr.merged_at = ts("2026-12-01T12:00:00Z");

    let emergency_settings = Settings::defaults(&MERGED_MR_PARAMETERS)
        .with(
            EMERGENCY_LABEL.key,
            SettingValue::Label {
                label: "emergency".to_owned(),
            },
        )
        .with(
            RETROSPECTIVE_APPROVAL_DAYS.key,
            SettingValue::Days { days: 2 },
        );

    // 1. Inside retro-approval window (1 day after merge, deadline is 2 days): NEVER a pass!
    let mut inside_window = base_window(vec![emergency_mr.clone()]);
    inside_window.finished_at = ts("2026-12-02T12:00:00Z");
    let res_inside = rules::evaluate_merged_mr_approved(&inside_window, emergency_settings.clone());
    assert_replays(&res_inside, Outcome::InsufficientEvidence);

    // 2. Past retro-approval window without retro approval -> Failed.
    let mut past_window = base_window(vec![emergency_mr.clone()]);
    past_window.finished_at = ts("2026-12-04T00:00:00Z");
    let res_past = rules::evaluate_merged_mr_approved(&past_window, emergency_settings.clone());
    assert_replays(&res_past, Outcome::Failed);

    // 3. With independent retrospective approval within window -> Passed.
    let mut with_retro = emergency_mr.clone();
    with_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-carol".to_owned(),
        approver_gitlab_username: Some("carol".to_owned()),
        approver_email: None,
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Reviewed incident fix post-deploy".to_owned(),
    });
    let mut reading_retro = base_window(vec![with_retro]);
    reading_retro.finished_at = ts("2026-12-04T00:00:00Z");
    let res_retro = rules::evaluate_merged_mr_approved(&reading_retro, emergency_settings.clone());
    assert_replays(&res_retro, Outcome::Passed);

    // 4. Self retrospective approval by author does NOT pass.
    let mut with_self_retro = emergency_mr.clone();
    with_self_retro.retrospective_approval = Some(RetrospectiveApprovalReceipt {
        approver_member_id: "member-alice".to_owned(),
        approver_gitlab_username: Some("alice".to_owned()),
        approver_email: None,
        approved_at: ts("2026-12-02T10:00:00Z"),
        reason: "Self-approved".to_owned(),
    });
    let mut reading_self_retro = base_window(vec![with_self_retro]);
    reading_self_retro.finished_at = ts("2026-12-04T00:00:00Z");
    let res_self_retro =
        rules::evaluate_merged_mr_approved(&reading_self_retro, emergency_settings);
    assert_replays(&res_self_retro, Outcome::Failed);

    // 5. Unset retrospective_approval_days while emergency_label is set -> InsufficientEvidence.
    let missing_days = Settings::defaults(&MERGED_MR_PARAMETERS).with(
        EMERGENCY_LABEL.key,
        SettingValue::Label {
            label: "emergency".to_owned(),
        },
    );
    let res_unset_days =
        rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr.clone()]), missing_days);
    assert_replays(&res_unset_days, Outcome::InsufficientEvidence);

    // 6. Unset emergency_label while retrospective_approval_days is set -> InsufficientEvidence.
    let missing_label = Settings::defaults(&MERGED_MR_PARAMETERS).with(
        RETROSPECTIVE_APPROVAL_DAYS.key,
        SettingValue::Days { days: 2 },
    );
    let res_unset_label =
        rules::evaluate_merged_mr_approved(&base_window(vec![emergency_mr]), missing_label);
    assert_replays(&res_unset_label, Outcome::InsufficientEvidence);
}

#[test]
fn replay_rejects_unnormalized_settings_and_inconsistent_counts() {
    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![base_mr()]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    let bundle = assert_replays(&result, Outcome::Passed);

    // Mutate recorded count to disagree with mergeRequests length -> replay rejects.
    let mut bad_count = bundle;
    bad_count.record["judged"]["totalMergeRequests"] = json!(99);
    assert!(bad_count.replay_judged(RULES, &JUDGES).is_err());
}

#[tokio::test]
async fn unfinished_pagination_reports_insufficient_evidence_and_never_passes() {
    let fake = FakeGitLab::start("glpat-test-pagination").await;
    fake.set(
        "/api/v4/projects/101/merge_requests?state=merged&target_branch=main&updated_after=2026-12-01T00%3A00%3A00%2B00%3A00&order_by=updated_at&sort=asc&per_page=100&page=1",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": {"id": 10, "username": "alice", "name": "Alice"},
            "merge_user": {"id": 20, "username": "bob", "name": "Bob"},
            "labels": []
        }]))
        .header("x-next-page", "2"),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests?state=merged&target_branch=main&updated_after=2026-12-01T00%3A00%3A00%2B00%3A00&order_by=updated_at&sort=asc&per_page=100&page=2",
        FakePage::status(StatusCode::INTERNAL_SERVER_ERROR, json!({"message": "500"})),
    );

    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let token = AccessToken::parse("glpat-test-pagination").unwrap();
    let listing = client
        .list_merged_merge_requests(&token, 101, "main", ts("2026-12-01T00:00:00Z"), None)
        .await;
    assert_eq!(listing.items.len(), 1);
    assert_eq!(listing.error, Some(SourceError::PaginationGap));

    let mut reading = base_window(vec![base_mr()]);
    reading.listing_error = listing.error;
    let result =
        rules::evaluate_merged_mr_approved(&reading, Settings::defaults(&MERGED_MR_PARAMETERS));
    assert_replays(&result, Outcome::InsufficientEvidence);
    assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
}

#[tokio::test]
async fn offset_pagination_reads_multiple_pages_and_detects_missing_pages() {
    let fake = FakeGitLab::start("glpat-test-pages").await;
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=1",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "corp/a",
            "default_branch": "main",
            "archived": false
        }]))
        .header("x-next-page", "2")
        .header("x-total-pages", "2"),
    );
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=2",
        FakePage::ok(json!([{
            "id": 102,
            "path_with_namespace": "corp/b",
            "default_branch": "main",
            "archived": false
        }]))
        .header("x-next-page", "")
        .header("x-total-pages", "2"),
    );

    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let token = AccessToken::parse("glpat-test-pages").unwrap();
    let listing = client.list_projects(&token, None).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 2);

    // Silent truncation: x-total-pages says 3 but x-next-page is empty on page 1 -> PaginationGap.
    fake.set(
        "/api/v4/projects?membership=true&per_page=100&page=1",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "corp/a",
            "default_branch": "main",
            "archived": false
        }]))
        .header("x-next-page", "")
        .header("x-total-pages", "3"),
    );
    let truncated = client.list_projects(&token, None).await;
    assert_eq!(truncated.error, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn approval_rule_on_production_branch_and_free_tier_plan_limit() {
    let fake = FakeGitLab::start("glpat-test-free-tier").await;
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{"id": 1, "name": "release/*", "allow_force_push": false}])),
    );
    // Free tier: /approval_rules returns 404 (CE) or 403 plan limit (SaaS Free).
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::status(
            StatusCode::FORBIDDEN,
            json!({"message": "This feature is not available on your current plan"}),
        ),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::status(StatusCode::NOT_FOUND, json!({"message": "404 Not Found"})),
    );

    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let token = AccessToken::parse("glpat-test-free-tier").unwrap();
    let protected = client.project_protected_branches(&token, 101, None).await;
    let rules_listing = client.project_approval_rules(&token, 101, None).await;
    let approvals_res = client.project_approvals(&token, 101, None).await;
    assert_eq!(rules_listing.error, Some(SourceError::PlanUnavailable));
    assert_eq!(approvals_res, Err(SourceError::PlanUnavailable));

    let free_reading = ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/free-app".to_owned(),
        production_branch: "release/prod".to_owned(),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: protected.clone(),
        approval_rules: rules_listing,
        project_approvals_error: approvals_res.err(),
    };
    let free_result = rules::evaluate_approval_rule_on_production_branch(
        &free_reading,
        Settings::defaults(&APPROVAL_RULE_PARAMETERS),
    );
    assert_replays(&free_result, Outcome::InsufficientEvidence);
    assert_eq!(
        free_result.collection().rule.id,
        APPROVAL_RULE_ON_PRODUCTION_BRANCH.id
    );
    assert_eq!(
        free_result.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(
        free_result
            .observations()
            .iter()
            .any(|o| o.detail.contains(PLAN_UNAVAILABLE_DETAIL))
    );

    // Premium/Ultimate with qualifying wildcard protected branch rule -> Passed.
    let premium_reading = ApprovalRuleReading {
        project_id: 101,
        project_path: "northwind/prod-app".to_owned(),
        production_branch: "release/prod".to_owned(),
        started_at: ts("2026-12-01T12:00:00Z"),
        finished_at: ts("2026-12-01T12:01:00Z"),
        project_error: None,
        protected_branches: protected,
        approval_rules: Listing {
            items: vec![GitLabApprovalRule {
                id: 5,
                name: "Production reviewers".to_owned(),
                rule_type: "regular".to_owned(),
                approvals_required: 2,
                applies_to_all_protected_branches: true,
                protected_branches: vec![GitLabProtectedBranchRef {
                    id: Some(1),
                    name: "release/*".to_owned(),
                }],
                eligible_approver_ids: vec![20, 30],
            }],
            error: None,
        },
        project_approvals_error: None,
    };
    let pass_result = rules::evaluate_approval_rule_on_production_branch(
        &premium_reading,
        Settings::defaults(&APPROVAL_RULE_PARAMETERS),
    );
    assert_replays(&pass_result, Outcome::Passed);

    // Operator raises minimum to 3..=5 -> fails when rule only requires 2.
    let stricter = Settings::defaults(&APPROVAL_RULE_PARAMETERS).with(
        REQUIRED_APPROVALS_RANGE.key,
        SettingValue::Range { min: 3, max: 5 },
    );
    let fail_result =
        rules::evaluate_approval_rule_on_production_branch(&premium_reading, stricter);
    assert_replays(&fail_result, Outcome::Failed);
}

#[test]
fn author_committers_and_reset_on_push_rules_cover_pass_fail_and_free_tier() {
    let make_reading =
        |approvals: Result<GitLabProjectApprovals, SourceError>| ProjectApprovalsReading {
            project_id: 101,
            project_path: "northwind/api".to_owned(),
            started_at: ts("2026-12-01T12:00:00Z"),
            finished_at: ts("2026-12-01T12:01:00Z"),
            project_error: None,
            approvals,
        };

    let good = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: true,
        selective_code_owner_removals: false,
        merge_requests_author_approval: false,
        merge_requests_disable_committers_approval: true,
        disable_overriding_approvers_per_merge_request: Some(true),
    }));
    let r_author_pass = rules::evaluate_author_and_committers_cannot_approve(&good);
    assert_eq!(
        r_author_pass.collection().rule.id,
        AUTHOR_AND_COMMITTERS_CANNOT_APPROVE.id
    );
    assert_replays(&r_author_pass, Outcome::Passed);
    let r_reset_pass = rules::evaluate_approvals_reset_on_push(&good);
    assert_eq!(
        r_reset_pass.collection().rule.id,
        APPROVALS_RESET_ON_PUSH.id
    );
    assert_replays(&r_reset_pass, Outcome::Passed);

    // Author allowed -> fail; selective_code_owner_removals alone -> fail.
    let bad = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: false,
        selective_code_owner_removals: true,
        merge_requests_author_approval: true,
        merge_requests_disable_committers_approval: true,
        disable_overriding_approvers_per_merge_request: Some(false),
    }));
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&bad),
        Outcome::Failed,
    );
    let r_reset_fail = rules::evaluate_approvals_reset_on_push(&bad);
    assert_replays(&r_reset_fail, Outcome::Failed);
    assert!(
        r_reset_fail
            .observations()
            .iter()
            .any(|o| o.detail.contains("selective_code_owner_removals"))
    );

    // Committers allowed -> fail.
    let committer_allowed = make_reading(Ok(GitLabProjectApprovals {
        reset_approvals_on_push: true,
        selective_code_owner_removals: false,
        merge_requests_author_approval: false,
        merge_requests_disable_committers_approval: false,
        disable_overriding_approvers_per_merge_request: None,
    }));
    assert_replays(
        &rules::evaluate_author_and_committers_cannot_approve(&committer_allowed),
        Outcome::Failed,
    );

    // Free tier -> OutOfLicence + InsufficientEvidence + plan message.
    let free = make_reading(Err(SourceError::PlanUnavailable));
    let r_author_free = rules::evaluate_author_and_committers_cannot_approve(&free);
    assert_replays(&r_author_free, Outcome::InsufficientEvidence);
    assert_eq!(
        r_author_free.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert!(
        r_author_free
            .observations()
            .iter()
            .any(|o| o.detail.contains(PLAN_UNAVAILABLE_DETAIL))
    );
    let r_reset_free = rules::evaluate_approvals_reset_on_push(&free);
    assert_replays(&r_reset_free, Outcome::InsufficientEvidence);
    assert_eq!(
        r_reset_free.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
}

#[test]
fn token_expiry_warning_surfaces_without_changing_check_results() {
    let now = ts("2026-12-01T12:00:00Z");
    let expires_in_3_days = Some(now + Duration::days(3));
    let expires_in_30_days = Some(now + Duration::days(30));

    // Inside warning threshold -> warning produced.
    let warning = rules::token_expiry_warning(expires_in_3_days, Some(14), now);
    assert!(warning.is_some());
    assert_eq!(warning.as_ref().unwrap().days_remaining, 3);

    // Outside warning threshold -> no warning.
    assert!(rules::token_expiry_warning(expires_in_30_days, Some(14), now).is_none());

    // Unset threshold -> no warning (no invented default).
    assert!(rules::token_expiry_warning(expires_in_3_days, None, now).is_none());

    // Check outcomes remain completely unaffected by token expiry health warnings.
    let pass_result = rules::evaluate_merged_mr_approved(
        &base_window(vec![base_mr()]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_eq!(pass_result.outcome(), Outcome::Passed);

    let mut failed_mr = base_mr();
    failed_mr.approvers.clear();
    let fail_result = rules::evaluate_merged_mr_approved(
        &base_window(vec![failed_mr]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    assert_eq!(fail_result.outcome(), Outcome::Failed);
}

#[tokio::test]
async fn project_scope_isolation_reads_project_a_and_reports_project_b_unreachable() {
    let fake = FakeGitLab::start("glpat-project-a-only").await;
    fake.restrict_to_projects(&[101]);
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "corp/project-a",
            "default_branch": "main",
            "archived": false
        })),
    );
    fake.set(
        "/api/v4/projects/202",
        FakePage::ok(json!({
            "id": 202,
            "path_with_namespace": "corp/project-b",
            "default_branch": "main",
            "archived": false
        })),
    );

    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let token = AccessToken::parse("glpat-project-a-only").unwrap();

    // Project A is readable.
    let proj_a = client.get_project(&token, 101, None).await.unwrap();
    assert_eq!(proj_a.path_with_namespace, "corp/project-a");

    // Project B is unreachable with project A's token.
    let proj_b_err = client.get_project(&token, 202, None).await.unwrap_err();
    assert_eq!(proj_b_err, SourceError::ProjectUnreachable);

    let mut reading_b = base_window(Vec::new());
    reading_b.project_id = 202;
    reading_b.project_path = "project/202".to_owned();
    reading_b.project_error = Some(proj_b_err);
    let result_b =
        rules::evaluate_merged_mr_approved(&reading_b, Settings::defaults(&MERGED_MR_PARAMETERS));
    assert_replays(&result_b, Outcome::InsufficientEvidence);
    assert!(
        result_b
            .observations()
            .iter()
            .any(|o| o.detail.contains("unreachable") && o.detail.contains("202"))
    );
}

#[tokio::test]
async fn self_managed_tls_rejects_untrusted_cert_and_trusts_private_ca() {
    // Production builder rejects plain HTTP.
    assert_eq!(
        GitLabClient::production("http://gitlab.corp.example", None).unwrap_err(),
        ConfigError::InvalidBaseUrl
    );

    let tls = FakeTlsGitLab::start("glpat-self-managed-tls").await;
    let token = AccessToken::parse("glpat-self-managed-tls").unwrap();

    // Without trusting the private CA, TLS verification is ON and MUST fail.
    let untrusted = GitLabClient::production(&tls.origin, None).unwrap();
    assert_eq!(
        untrusted.inspect_token(&token).await.unwrap_err(),
        SourceError::Unavailable
    );

    // With the private CA PEM trusted, TLS verification succeeds end-to-end.
    let trusted = GitLabClient::production(&tls.origin, Some(&tls.ca_cert_pem)).unwrap();
    let meta = trusted.inspect_token(&token).await.unwrap();
    assert!(meta.has_only_read_api());
    let project = trusted.get_project(&token, 101, None).await.unwrap();
    assert_eq!(project.path_with_namespace, "corp/platform-api");

    // Malformed PEM is rejected at configuration time.
    assert_eq!(
        GitLabClient::production(&tls.origin, Some("not a pem cert")).unwrap_err(),
        ConfigError::InvalidCaCertificate
    );
}

#[tokio::test]
async fn http_errors_distinguish_401_403_and_429_and_reject_write_scopes() {
    let fake = FakeGitLab::start("glpat-error-check").await;
    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let token = AccessToken::parse("glpat-error-check").unwrap();

    // 401 -> Authentication (expired/revoked token).
    fake.force_response(
        StatusCode::UNAUTHORIZED,
        json!({"message": "401 Unauthorized - token expired"}),
    );
    assert_eq!(
        client.inspect_token(&token).await.unwrap_err(),
        SourceError::Authentication
    );

    // 403 insufficient_scope -> ScopeDenied (distinct from 401 and 429).
    fake.force_response(
        StatusCode::FORBIDDEN,
        json!({"error": "insufficient_scope"}),
    );
    assert_eq!(
        client.inspect_token(&token).await.unwrap_err(),
        SourceError::ScopeDenied
    );

    // 429 -> RateLimited.
    fake.force_response(
        StatusCode::TOO_MANY_REQUESTS,
        json!({"message": "Retry later"}),
    );
    assert_eq!(
        client.inspect_token(&token).await.unwrap_err(),
        SourceError::RateLimited
    );

    // Write scope (`api`) fails `has_only_read_api`.
    fake.clear_forced_response();
    fake.set_token_self(2, "overprivileged", &["api"], None, true, false);
    let meta = client.inspect_token(&token).await.unwrap();
    assert!(!meta.has_only_read_api());

    fake.set_token_self(
        3,
        "mixed-scopes",
        &["read_api", "write_repository"],
        None,
        true,
        false,
    );
    let meta_mixed = client.inspect_token(&token).await.unwrap();
    assert!(!meta_mixed.has_only_read_api());

    fake.set_token_self(4, "least-priv", &["read_api"], None, true, false);
    let meta_ok = client.inspect_token(&token).await.unwrap();
    assert!(meta_ok.has_only_read_api());
}

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn token_never_appears_in_debug_receipts_observations_or_logs() {
    let secret = "glpat-SYNTHETIC-SECRET-NEVER-LEAK-987654321";
    let token = AccessToken::parse(secret).unwrap();
    let seal = fixture_seal();
    let sealed = seal
        .seal("northwind", "https://gitlab.example", &token)
        .unwrap();
    assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

    let connect_req: ConnectRequest = serde_json::from_value(json!({
        "baseUrl": "https://gitlab.example",
        "token": secret,
        "scheduleEnabled": false
    }))
    .unwrap();

    let logs = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();

    async {
        tracing::info!(?token, ?seal, ?connect_req, "testing gitlab redaction");
    }
    .with_subscriber(subscriber)
    .await;

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!logged.contains(secret));
    assert!(!format!("{token:?}").contains(secret));
    assert!(!format!("{seal:?}").contains(secret));
    assert!(!format!("{connect_req:?}").contains(secret));

    let result = rules::evaluate_merged_mr_approved(
        &base_window(vec![base_mr()]),
        Settings::defaults(&MERGED_MR_PARAMETERS),
    );
    let exported = serde_json::to_string(&portable::export("northwind", &result).unwrap()).unwrap();
    assert!(!exported.contains(secret));
}

#[test]
fn branch_pattern_matches_exact_and_wildcards() {
    assert!(rules::branch_pattern_matches("main", "main"));
    assert!(!rules::branch_pattern_matches("main", "mainline"));
    assert!(rules::branch_pattern_matches("release/*", "release/1.0"));
    assert!(rules::branch_pattern_matches("*", "anything"));
    assert!(!rules::branch_pattern_matches("release/*", "main"));
}

#[test]
fn upstream_auth_and_scope_errors_map_to_conflict_not_oc_401_or_403() {
    for (error, code) in [
        (SourceError::Authentication, "gitlab_token_refused"),
        (SourceError::ScopeDenied, "gitlab_scope_denied"),
        (
            SourceError::ProjectUnreachable,
            "gitlab_project_unreachable",
        ),
        (SourceError::PlanUnavailable, "gitlab_plan_unavailable"),
    ] {
        let (status, body) = routes::map_source_error(error);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.0.error, code);
    }
}

#[test]
fn approval_rule_catalog_covers_all_four_shipped_rules() {
    assert_eq!(RULES.len(), 4);
    assert_eq!(rules::CATALOG.len(), 4);
    assert_eq!(JUDGES.len(), 4);
    for (rule, entry) in RULES.iter().zip(rules::CATALOG.iter()) {
        assert_eq!(rule.id, entry.rule.id);
        assert!(entry.knows_version(rule.version));
    }
}

// ---- DB-backed integration tests ----

#[cfg(test)]
async fn db_pool_and_workspace(suffix: &str) -> (sqlx::PgPool, String, access::Member) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let unique = format!(
        "gitlab-test-{suffix}-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let workspace = unique.chars().take(60).collect::<String>();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         VALUES ($1, 'op-1', 'operator')
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let member = access::Member::new(&workspace, "op-1", access::Role::Operator, &[]);
    (pool, workspace, member)
}

async fn setup_full_fake_gitlab(token_str: &str) -> FakeGitLab {
    let fake = FakeGitLab::start(token_str).await;
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{"id": 1, "name": "main", "allow_force_push": false}])),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([{
            "id": 9,
            "name": "Production",
            "rule_type": "regular",
            "approvals_required": 1,
            "applies_to_all_protected_branches": true,
            "protected_branches": [{"id": 1, "name": "main"}],
            "eligible_approvers": [{"id": 20, "username": "bob", "name": "Bob"}]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": true,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": {"id": 10, "username": "alice", "name": "Alice"},
            "merge_user": {"id": 20, "username": "bob", "name": "Bob"},
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": [{
                "user": {"id": 20, "username": "bob", "name": "Bob"},
                "approved_at": "2026-12-01T11:00:00Z",
                "approved_commit_sha": "abc123head"
            }]
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/commits",
        FakePage::ok(json!([{
            "id": "abc123head",
            "committed_date": "2026-12-01T10:00:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    fake
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_window_rerun_is_idempotent_with_no_duplicate_checks() {
    let (pool, workspace, member) = db_pool_and_workspace("idempotent").await;
    let token_str = "glpat-db-idempotent";
    let fake = setup_full_fake_gitlab(token_str).await;
    let seal = fixture_seal();
    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let meta = client.inspect_token(&token).await.unwrap();
    let sealed = seal.seal(&workspace, client.base_url(), &token).unwrap();
    let live_proj = client.get_project(&token, 101, None).await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed,
            token_metadata: &meta,
            token_expiry_warning_days: Some(14),
            interval_hours: Some(24),
            schedule_enabled: true,
        },
    )
    .await
    .unwrap();
    store::decide_project(
        &mut tx,
        &member,
        101,
        "selected",
        Some("main"),
        None,
        Ok(&live_proj),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };

    let first =
        store::collect_workspace(&pool, &seal, &workspace, Trigger::Scheduled, Some(window))
            .await
            .unwrap();
    assert_eq!(first.checks.len(), 4);
    assert!(first.checks.iter().all(|c| !c.reused_window));
    assert!(first.checks.iter().all(|c| c.outcome == "passed"));

    let count_after_first: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count_after_first, 4);

    // Re-running the exact same window produces zero duplicate checks.
    let second =
        store::collect_workspace(&pool, &seal, &workspace, Trigger::Scheduled, Some(window))
            .await
            .unwrap();
    assert_eq!(second.checks.len(), 4);
    assert!(second.checks.iter().all(|c| c.reused_window));
    let count_after_second: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count_after_second, count_after_first);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_disconnect_stops_collection_and_wipes_sealed_token() {
    let (pool, workspace, member) = db_pool_and_workspace("disconnect").await;
    let token_str = "glpat-db-disconnect";
    let fake = setup_full_fake_gitlab(token_str).await;
    let seal = fixture_seal();
    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let meta = client.inspect_token(&token).await.unwrap();
    let sealed = seal.seal(&workspace, client.base_url(), &token).unwrap();

    let mut tx = pool.begin().await.unwrap();
    store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed,
            token_metadata: &meta,
            token_expiry_warning_days: None,
            interval_hours: Some(24),
            schedule_enabled: true,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(store::disconnect(&mut tx, &member).await.unwrap());
    tx.commit().await.unwrap();

    let mut conn = pool.acquire().await.unwrap();
    let stored = store::connection(&mut conn, &workspace, false)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.sealed_token.is_none());
    assert!(stored.disconnected_at.is_some());
    assert!(
        store::configured_scopes(&mut conn, &workspace)
            .await
            .unwrap()
            .is_none()
    );

    let err = store::collect_workspace(&pool, &seal, &workspace, Trigger::Scheduled, None)
        .await
        .unwrap_err();
    assert_eq!(err, RunError::NotConnected);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn db_project_scope_isolation_records_unreachable_project_b() {
    let (pool, workspace, member) = db_pool_and_workspace("scope-iso").await;
    let token_str = "glpat-db-project-a-only";
    let fake = setup_full_fake_gitlab(token_str).await;
    fake.restrict_to_projects(&[101]);
    let seal = fixture_seal();
    let token = AccessToken::parse(token_str).unwrap();
    let client = GitLabClient::for_connection(&fake.origin, None).unwrap();
    let meta = client.inspect_token(&token).await.unwrap();
    let sealed = seal.seal(&workspace, client.base_url(), &token).unwrap();
    let probe_a = client.get_project(&token, 101, None).await;
    let probe_b = client.get_project(&token, 202, None).await;
    assert!(probe_a.is_ok());
    assert_eq!(probe_b, Err(SourceError::ProjectUnreachable));

    let mut tx = pool.begin().await.unwrap();
    store::save_connection(
        &mut tx,
        &member,
        &ConnectInput {
            base_url: client.base_url(),
            ca_cert_pem: None,
            sealed_token: &sealed,
            token_metadata: &meta,
            token_expiry_warning_days: None,
            interval_hours: Some(24),
            schedule_enabled: false,
        },
    )
    .await
    .unwrap();
    let saved_a = store::decide_project(
        &mut tx,
        &member,
        101,
        "selected",
        Some("main"),
        None,
        probe_a.as_ref().map_err(|e| *e),
    )
    .await
    .unwrap();
    let saved_b = store::decide_project(
        &mut tx,
        &member,
        202,
        "selected",
        Some("main"),
        None,
        probe_b.as_ref().map_err(|e| *e),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(saved_a.accessible);
    assert!(!saved_b.accessible);

    let window = ExplicitWindow {
        from: ts("2026-12-01T00:00:00Z"),
        until: ts("2026-12-02T00:00:00Z"),
    };
    let summary =
        store::collect_workspace(&pool, &seal, &workspace, Trigger::Scheduled, Some(window))
            .await
            .unwrap();
    let checks_a: Vec<_> = summary
        .checks
        .iter()
        .filter(|c| c.project_id == 101)
        .collect();
    let checks_b: Vec<_> = summary
        .checks
        .iter()
        .filter(|c| c.project_id == 202)
        .collect();
    assert_eq!(checks_a.len(), 4);
    assert!(checks_a.iter().all(|c| c.outcome == "passed"));
    assert_eq!(checks_b.len(), 4);
    assert!(
        checks_b
            .iter()
            .all(|c| c.outcome == "insufficient_evidence")
    );
}
