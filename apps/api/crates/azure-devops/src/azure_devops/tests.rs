//! Comprehensive unit, fixture, mock-HTTP, offline-replay, and secret-redaction tests for all
//! 11 critical Azure DevOps Services rules (IAN-216).

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::json;

use super::{
    TokenSeal,
    auth::{
        AuthError, AuthHeader, AuthKind, Credentials, SecretMaterial, client_assertion, thumbprint,
    },
    client::{
        AdoClient, AdvSecAlertType, CompletionOptions, IdentityRef, PolicyConfiguration,
        PullRequest, ReviewerVote, SourceError, UnexpandedGroup, UserEntitlement, parse_base_url,
        valid_organization,
    },
    constants::{
        ALL_READ_ONLY_SCOPES, MIN_APPROVAL_COUNT_POLICY_TYPE_ID, SCOPE_ADVSEC, SCOPE_AUDIT_LOG,
        SCOPE_CODE, SCOPE_GRAPH, SCOPE_MEMBER_ENTITLEMENT, SCOPE_PURPOSES, VOTE_APPROVED,
        VOTE_APPROVED_WITH_SUGGESTIONS, VOTE_NO_VOTE, VOTE_REJECTED, VOTE_WAITING_FOR_AUTHOR,
    },
    routes::ConnectRequest,
    rules::{
        self, ADVSEC_CRITICAL_HIGH_WITHIN_SLA, ADVSEC_SCANNING_ENABLED,
        ADVSEC_SECRET_ALERTS_RESOLVED, AUDITING_ON, AdvSecReadStatus, CATALOG,
        COLLECTION_ADMINS_APPROVED, CREATOR_VOTE_NOT_COUNTED, IN_SCOPE_REPOSITORIES_COVERED,
        JUDGES, JudgedAdminMember, JudgedAdvSecAlert, JudgedAdvSecEnablement, JudgedAdvSecSecrets,
        JudgedAdvSecVulns, JudgedAuditing, JudgedCollectionAdmins, JudgedCreatorVote,
        JudgedMinReviewers, JudgedProjectVisibility, JudgedRepoCoverage, MERGED_PR_APPROVED,
        MIN_REVIEWERS_POLICY, PARAMETERS, PUBLIC_PROJECTS_APPROVED, RULES, Receipt,
        ReceiptCheckEntry, ReplayError, USERS_LINKED_TO_CURRENT_PEOPLE,
        pr_approval::{self, JudgedRepoPrs, ObservedPullRequest, PrVerdict, RetrospectiveApproval},
    },
    store::{
        NotCoveredReason, RepositoryDecision, StoredRepository, not_covered_repositories,
        repo_coverage_judged,
    },
    test_support::{FakeAdo, ScriptedResponse},
};
use crate::{
    connector_contract::{
        CheckResult, Coverage, CoverageReason, Outcome, Target,
        portable::{self, Bundle},
    },
    hr_roster::{self, Person, Roster, Status as HrStatus},
    test_settings::{Settings, State, TestParameterValue as ParamValue},
};

const WORKSPACE: &str = "ws-northwind";
const ORG: &str = "northwind";
const REPO_ID: &str = "repo-payments-1";
const REPO_NAME: &str = "Core/payments-api";

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap()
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
    closed_at: DateTime<Utc>,
    reviewers: Vec<ReviewerVote>,
) -> PullRequest {
    PullRequest {
        pull_request_id: pr_id,
        title: Some(format!("PR #{pr_id}")),
        status: Some("completed".to_owned()),
        created_by: Some(identity(
            creator_id,
            &format!("{creator_id}@northwind.example"),
        )),
        closed_by: Some(identity(
            creator_id,
            &format!("{creator_id}@northwind.example"),
        )),
        closed_date: Some(closed_at),
        target_ref_name: Some("refs/heads/main".to_owned()),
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
    let bundle = portable::export(WORKSPACE, result).expect("bundle exports");
    let verified = bundle
        .replay_judged(RULES, &JUDGES)
        .expect("bundle replays offline");
    assert_eq!(verified.outcome, expected);
}

// =============================================================================
// 1. Catalog / Contract Alignment & Scope Safety
// =============================================================================

#[test]
fn catalog_rules_and_judges_cover_all_11_critical_tests_with_no_write_or_token_admin_scopes() {
    assert_eq!(RULES.len(), 11);
    assert_eq!(CATALOG.len(), 11);
    assert_eq!(JUDGES.len(), 11);
    assert_eq!(PARAMETERS.len(), 8);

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
    ];
    for (idx, expected) in expected_ids.iter().enumerate() {
        assert_eq!(RULES[idx].id, *expected);
        assert_eq!(CATALOG[idx].rule.id, *expected);
        assert_eq!(JUDGES[idx].rule_id, *expected);
        assert_eq!(RULES[idx].version, format!("{expected}@1"));
        assert!(RULES[idx].record_addressed);
        assert!(!RULES[idx].permissions.is_empty());
    }

    // NEVER request vso.tokenadministration or any write/manage scope (note
    // `vso.memberentitlementmanagement` is Microsoft's read-only entitlement scope name).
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

// =============================================================================
// 2. First Check: ado-merged-pr-approved (ALL Acceptance Cases + Offline Replay)
// =============================================================================

#[test]
fn ado_merged_pr_approved_covers_every_acceptance_case_and_replays_offline() {
    let now = fixed_time();
    let settings = pr_settings(Some("emergency"), Some(2));

    // Case 1a: Approved by another individual person (vote 10) -> Passed
    let approved = ObservedPullRequest {
        pull_request: base_pr(
            101,
            "alice",
            now - Duration::hours(6),
            vec![reviewer("bob", VOTE_APPROVED, false, false, vec![])],
        ),
        labels: Some(vec![]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &approved, &settings, now);
    assert_eq!(r.verdict, PrVerdict::Approved);
    assert_eq!(r.verdict.outcome(), Outcome::Passed);
    assert_eq!(r.pull_request_id, 101);
    assert_eq!(r.created_by_id.as_deref(), Some("alice"));
    assert_eq!(r.target_ref_name.as_deref(), Some("refs/heads/main"));
    assert_eq!(r.bypass_policy, Some(false));

    // Case 1b: Individual voting for a group with vote 5 (Approved with suggestions) -> Passed
    let member_for_group = ObservedPullRequest {
        pull_request: base_pr(
            102,
            "alice",
            now - Duration::hours(5),
            vec![
                reviewer("team-sec", VOTE_APPROVED, true, false, vec![]),
                reviewer(
                    "carol",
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
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &member_for_group, &settings, now);
    assert_eq!(r.verdict, PrVerdict::Approved);
    assert_eq!(r.verdict.outcome(), Outcome::Passed);
    assert_eq!(r.reviewers[1].voted_for, vec!["team-sec"]);

    // Case 2: Creator-only approval -> Failed
    let creator_only = ObservedPullRequest {
        pull_request: base_pr(
            103,
            "alice",
            now - Duration::hours(4),
            vec![reviewer("alice", VOTE_APPROVED, false, false, vec![])],
        ),
        labels: Some(vec!["feature".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &creator_only, &settings, now);
    assert_eq!(r.verdict, PrVerdict::CreatorOnlyApproval);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 3: Rejected (-10) but completed (even with another approval!) -> Failed
    let rejected = ObservedPullRequest {
        pull_request: base_pr(
            104,
            "alice",
            now - Duration::hours(4),
            vec![
                reviewer("bob", VOTE_APPROVED, false, false, vec![]),
                reviewer("dave", VOTE_REJECTED, false, false, vec![]),
            ],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &rejected, &settings, now);
    assert_eq!(r.verdict, PrVerdict::RejectedByReviewer);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 4: Group container approval ONLY (isContainer: true, no individual approval) -> Failed
    let group_only = ObservedPullRequest {
        pull_request: base_pr(
            105,
            "alice",
            now - Duration::hours(4),
            vec![reviewer("team-sec", VOTE_APPROVED, true, false, vec![])],
        ),
        labels: Some(vec![]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &group_only, &settings, now);
    assert_eq!(r.verdict, PrVerdict::GroupOnlyApproval);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 5: Emergency change INSIDE retrospective-approval window -> InsufficientEvidence (NEVER Pass!)
    let emergency_inside = ObservedPullRequest {
        pull_request: base_pr(
            106,
            "alice",
            now - Duration::hours(12),
            vec![reviewer("bob", VOTE_NO_VOTE, false, false, vec![])],
        ),
        labels: Some(vec!["EMERGENCY".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_inside, &settings, now);
    assert_eq!(r.verdict, PrVerdict::EmergencyInsideWindow);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(r.emergency_label_matched.as_deref(), Some("EMERGENCY"));
    assert_eq!(r.retrospective_approval_days, Some(2));
    assert!(r.retrospective_deadline.is_some());

    // Case 6a: Emergency change PAST window without retro approval -> Failed
    let emergency_past = ObservedPullRequest {
        pull_request: base_pr(
            107,
            "alice",
            now - Duration::days(3),
            vec![reviewer(
                "bob",
                VOTE_WAITING_FOR_AUTHOR,
                false,
                false,
                vec![],
            )],
        ),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_past, &settings, now);
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 6b: Emergency change with valid independent retro approval within window -> Passed
    let emergency_retro_ok = ObservedPullRequest {
        pull_request: base_pr(108, "alice", now - Duration::days(3), vec![]),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-carol".to_owned(),
            approver_ado_id: Some("carol".to_owned()),
            approved_at: now - Duration::days(2),
            reason: "Verified hotfix diff after incident #42".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_retro_ok, &settings, now);
    assert_eq!(r.verdict, PrVerdict::EmergencyRetroApproved);
    assert_eq!(r.verdict.outcome(), Outcome::Passed);
    assert!(r.retrospective_approval.is_some());

    // Case 6c: Emergency change retro-approved by its OWN creator past deadline -> Failed
    let emergency_self_retro = ObservedPullRequest {
        pull_request: base_pr(109, "alice", now - Duration::days(3), vec![]),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-alice".to_owned(),
            approver_ado_id: Some("alice".to_owned()),
            approved_at: now - Duration::days(2),
            reason: "Self approval".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_self_retro, &settings, now);
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 6d: Emergency change retro-approved AFTER deadline -> Failed
    let emergency_late_retro = ObservedPullRequest {
        pull_request: base_pr(110, "alice", now - Duration::days(4), vec![]),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: Some(RetrospectiveApproval {
            approver_member_id: "mem-carol".to_owned(),
            approver_ado_id: Some("carol".to_owned()),
            approved_at: now - Duration::hours(12),
            reason: "Late review".to_owned(),
        }),
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_late_retro, &settings, now);
    assert_eq!(r.verdict, PrVerdict::EmergencyPastDeadline);
    assert_eq!(r.verdict.outcome(), Outcome::Failed);

    // Case 7a: Unreadable labels on unapproved PR -> InsufficientEvidence
    let labels_unreadable = ObservedPullRequest {
        pull_request: base_pr(111, "alice", now - Duration::hours(2), vec![]),
        labels: None,
        retrospective_approval: None,
    };
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &labels_unreadable, &settings, now);
    assert_eq!(r.verdict, PrVerdict::LabelsUnreadable);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);

    // Case 7b: Unset emergency label setting -> InsufficientEvidence
    let no_label_setting = pr_settings(None, Some(2));
    let r = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        &emergency_inside,
        &no_label_setting,
        now,
    );
    assert_eq!(r.verdict, PrVerdict::MissingEmergencyLabelSetting);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);

    // Case 7c: Unset retro-approval time setting on emergency PR -> InsufficientEvidence
    let no_days_setting = pr_settings(Some("emergency"), None);
    let r = pr_approval::evaluate_pr(REPO_ID, REPO_NAME, &emergency_inside, &no_days_setting, now);
    assert_eq!(r.verdict, PrVerdict::MissingRetroApprovalTimeSetting);
    assert_eq!(r.verdict.outcome(), Outcome::InsufficientEvidence);

    // Case 7d: Truncated PR listing -> InsufficientEvidence (NEVER a pass on partial listing!)
    let truncated_repo = JudgedRepoPrs {
        repository_id: REPO_ID.to_owned(),
        repository_name: REPO_NAME.to_owned(),
        production_branch: Some("refs/heads/main".to_owned()),
        listing_complete: false,
        prs: vec![approved.clone()],
    };
    let (res, _) = pr_approval::check_result(
        WORKSPACE,
        &truncated_repo,
        &settings,
        Coverage::interrupted(true, CoverageReason::PaginationGap),
        Some(now - Duration::days(7)),
        now - Duration::seconds(5),
        now,
    );
    assert_portable_replay(&res, Outcome::InsufficientEvidence);

    // Case 8: Complete passing repo replays deterministically via BOTH portable Bundle & Receipt
    let passing_repo = JudgedRepoPrs {
        repository_id: REPO_ID.to_owned(),
        repository_name: REPO_NAME.to_owned(),
        production_branch: Some("refs/heads/main".to_owned()),
        listing_complete: true,
        prs: vec![approved, member_for_group, emergency_retro_ok],
    };
    let (pass_res, pass_eval) = pr_approval::check_result(
        WORKSPACE,
        &passing_repo,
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
            judged: serde_json::to_value(&passing_repo).unwrap(),
        }],
    };
    let replayed = receipt.replay().expect("Receipt replays offline");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].outcome, Outcome::Passed);

    // Tampering with recorded outcome fails offline replay!
    let mut tampered = receipt;
    tampered.entries[0].outcome = Outcome::Failed;
    assert!(matches!(
        tampered.replay(),
        Err(ReplayError::OutcomeMismatch { .. })
    ));

    // Tampering with exported Bundle fails portable verification!
    let mut bundle: Bundle = portable::export(WORKSPACE, &pass_res).unwrap();
    bundle.record["outcome"] = json!("failed");
    assert!(bundle.replay_judged(RULES, &JUDGES).is_err());
}

// =============================================================================
// 3. Remaining 10 Critical Rules (Pass, Fail, InsufficientEvidence + Replay)
// =============================================================================

#[test]
fn ado_min_reviewers_and_creator_vote_rules_pass_fail_and_insufficient_with_replay() {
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
    let default_min_settings = Settings::defaults(rules::MIN_REVIEWERS_PARAMS.parameters);

    // Min reviewers: PASS
    let res = rules::min_reviewers_check(
        WORKSPACE,
        target.clone(),
        &JudgedMinReviewers {
            production_branch: Some("refs/heads/main".to_owned()),
            policy_type_verified: Some(true),
            policies_complete: true,
            policies: vec![good_policy.clone()],
        },
        &default_min_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Passed);

    // Min reviewers: FAIL (operator requires min 3, policy only requires 2)
    let strict_settings = default_min_settings.clone().with(
        rules::PARAM_MIN_REVIEWERS_RANGE.key,
        ParamValue::Range { min: 3, max: 5 },
    );
    let res = rules::min_reviewers_check(
        WORKSPACE,
        target.clone(),
        &JudgedMinReviewers {
            production_branch: Some("refs/heads/main".to_owned()),
            policy_type_verified: Some(true),
            policies_complete: true,
            policies: vec![good_policy.clone()],
        },
        &strict_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Failed);

    // Min reviewers: INSUFFICIENT (policy omitted minimumApproverCount)
    let mut missing_count = good_policy.clone();
    missing_count.minimum_approver_count = None;
    let res = rules::min_reviewers_check(
        WORKSPACE,
        target.clone(),
        &JudgedMinReviewers {
            production_branch: Some("refs/heads/main".to_owned()),
            policy_type_verified: Some(true),
            policies_complete: true,
            policies: vec![missing_count],
        },
        &default_min_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::InsufficientEvidence);

    // Creator vote not counted: PASS
    let res = rules::creator_vote_check(
        target.clone(),
        &JudgedCreatorVote {
            production_branch: Some("refs/heads/main".to_owned()),
            policies_complete: true,
            policies: vec![good_policy.clone()],
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Passed);

    // Creator vote not counted: FAIL (creatorVoteCounts == true)
    let mut self_ok = good_policy.clone();
    self_ok.creator_vote_counts = Some(true);
    let res = rules::creator_vote_check(
        target.clone(),
        &JudgedCreatorVote {
            production_branch: Some("refs/heads/main".to_owned()),
            policies_complete: true,
            policies: vec![self_ok],
        },
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&res, Outcome::Failed);

    // Creator vote not counted: INSUFFICIENT (creatorVoteCounts omitted)
    let mut missing_creator = good_policy;
    missing_creator.creator_vote_counts = None;
    let res = rules::creator_vote_check(
        target,
        &JudgedCreatorVote {
            production_branch: Some("refs/heads/main".to_owned()),
            policies_complete: true,
            policies: vec![missing_creator],
        },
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

    // PASS: >= 1 audit entry returned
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

    // INSUFFICIENT: empty audit log (NEVER fail from API alone!)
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

    // FAIL: operator explicitly confirmed auditing policy is off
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
fn ado_collection_admins_approved_handles_approved_unapproved_and_unexpandable_entra_group() {
    let now = fixed_time();
    let target = Target {
        id: ORG.to_owned(),
        name: ORG.to_owned(),
    };
    let settings = Settings::defaults(rules::COLLECTION_ADMINS_PARAMS.parameters).with(
        rules::PARAM_APPROVED_COLLECTION_ADMINS.key,
        ParamValue::Names {
            names: vec!["alice@northwind.example".to_owned()],
        },
    );
    let alice = JudgedAdminMember {
        descriptor: "msa.alice".to_owned(),
        principal_name: Some("Alice@Northwind.example".to_owned()),
        mail_address: Some("alice@northwind.example".to_owned()),
        origin_id: None,
        via_group: None,
    };

    // PASS: all expanded members approved (case-insensitive)
    let pass = rules::collection_admins_check(
        WORKSPACE,
        target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            members: vec![alice.clone()],
            unexpanded_groups: vec![],
            unresolved_members: vec![],
        },
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass, Outcome::Passed);

    // FAIL: unapproved admin member
    let eve = JudgedAdminMember {
        descriptor: "msa.eve".to_owned(),
        principal_name: Some("eve@northwind.example".to_owned()),
        mail_address: Some("eve@northwind.example".to_owned()),
        origin_id: None,
        via_group: Some("Release Ops".to_owned()),
    };
    let fail = rules::collection_admins_check(
        WORKSPACE,
        target.clone(),
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            members: vec![alice.clone(), eve],
            unexpanded_groups: vec![],
            unresolved_members: vec![],
        },
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&fail, Outcome::Failed);

    // INSUFFICIENT: nested Entra AAD group cannot be expanded by Azure DevOps Graph
    let entra_gap = rules::collection_admins_check(
        WORKSPACE,
        target,
        &JudgedCollectionAdmins {
            listing_complete: true,
            pca_found: true,
            members: vec![alice],
            unexpanded_groups: vec![UnexpandedGroup {
                descriptor: "aadgp.platform-admins".to_owned(),
                display_name: "Entra Platform Admins".to_owned(),
                origin: Some("aad".to_owned()),
                reason: "nested Microsoft Entra group is not expanded by Azure DevOps Graph"
                    .to_owned(),
            }],
            unresolved_members: vec![],
        },
        &settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&entra_gap, Outcome::InsufficientEvidence);
}

#[test]
fn ado_users_linked_to_current_people_uses_hr_roster_and_handles_no_hr_leaver_and_service_id() {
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
                },
            ],
        },
    };
    let alice_user = UserEntitlement {
        id: "u-alice".to_owned(),
        descriptor: Some("aad.alice".to_owned()),
        principal_name: Some("alice@northwind.example".to_owned()),
        mail_address: Some("alice@northwind.example".to_owned()),
        display_name: Some("Alice".to_owned()),
        origin: Some("aad".to_owned()),
        subject_kind: Some("user".to_owned()),
        access_level_status: Some("active".to_owned()),
        license_display_name: Some("Basic".to_owned()),
        last_accessed_date: Some(now),
    };
    let sp_user = UserEntitlement {
        id: "sp-build-bot".to_owned(),
        descriptor: Some("aad.sp-build".to_owned()),
        principal_name: Some("sp-build-bot".to_owned()),
        mail_address: None,
        display_name: Some("Build Bot".to_owned()),
        origin: Some("aad".to_owned()),
        subject_kind: Some("servicePrincipal".to_owned()),
        access_level_status: Some("active".to_owned()),
        license_display_name: Some("Basic".to_owned()),
        last_accessed_date: Some(now),
    };
    let bob_leaver = UserEntitlement {
        id: "u-bob".to_owned(),
        descriptor: Some("aad.bob".to_owned()),
        principal_name: Some("bob@northwind.example".to_owned()),
        mail_address: Some("bob@northwind.example".to_owned()),
        display_name: Some("Bob".to_owned()),
        origin: Some("aad".to_owned()),
        subject_kind: Some("user".to_owned()),
        access_level_status: Some("active".to_owned()),
        license_display_name: Some("Basic".to_owned()),
        last_accessed_date: Some(now),
    };

    let service_settings = Settings::defaults(rules::USERS_LINKED_PARAMS.parameters).with(
        rules::PARAM_APPROVED_SERVICE_IDENTITIES.key,
        ParamValue::Names {
            names: vec!["sp-build-bot".to_owned()],
        },
    );

    // PASS: active HR person + approved service identity
    let judged_pass =
        rules::build_judged_users_linked(true, Some(2), &[alice_user.clone(), sp_user], Some(&hr));
    let pass = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_pass,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&pass, Outcome::Passed);

    // FAIL: active user matched to HR Leaver
    let judged_fail = rules::build_judged_users_linked(
        true,
        Some(2),
        &[alice_user.clone(), bob_leaver],
        Some(&hr),
    );
    let fail = rules::users_linked_check(
        WORKSPACE,
        target.clone(),
        &judged_fail,
        &service_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&fail, Outcome::Failed);

    // INSUFFICIENT: NO HR people source connected (explaining why)
    let judged_no_hr = rules::build_judged_users_linked(true, Some(1), &[alice_user], None);
    let no_hr = rules::users_linked_check(
        WORKSPACE,
        target,
        &judged_no_hr,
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

    // Public projects: private PASS even with unset list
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

    // Public projects: public with confirmed empty list -> FAIL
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

    // Public projects: public with unset list -> INSUFFICIENT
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

    // In-scope repositories covered + "not covered" list
    let mk_repo =
        |id: &str, name: &str, decision: Option<&str>, accessible: bool, branch: Option<&str>| {
            StoredRepository {
                repository_id: id.to_owned(),
                project_id: "proj-1".to_owned(),
                project_name: "Core".to_owned(),
                name: name.to_owned(),
                default_branch: Some("refs/heads/main".to_owned()),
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

    // PASS
    let repos_ok = vec![
        mk_repo(
            "r1",
            "payments",
            Some(RepositoryDecision::Selected.as_str()),
            true,
            Some("refs/heads/main"),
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
    let cov_pass = rules::repos_covered_check(
        WORKSPACE,
        org_target.clone(),
        &repo_coverage_judged(&repos_ok, true),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&cov_pass, Outcome::Passed);

    // FAIL (undecided repo + renamed selected repo reported in not_covered)
    let mut renamed = mk_repo(
        "r1",
        "payments-v2",
        Some("selected"),
        true,
        Some("refs/heads/main"),
    );
    renamed.decided_name = Some("Core/payments".to_owned());
    let undecided = mk_repo("r3", "new-service", None, true, None);
    let nc = not_covered_repositories(&[renamed.clone(), undecided.clone()]);
    assert_eq!(nc.len(), 2);
    assert!(
        nc.iter()
            .any(|r| r.reasons.contains(&NotCoveredReason::Renamed))
    );
    assert!(
        nc.iter()
            .any(|r| r.reasons.contains(&NotCoveredReason::Undecided))
    );
    let cov_fail = rules::repos_covered_check(
        WORKSPACE,
        org_target.clone(),
        &repo_coverage_judged(&[renamed, undecided], true),
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&cov_fail, Outcome::Failed);

    // INSUFFICIENT (listing failed)
    let cov_insuff = rules::repos_covered_check(
        WORKSPACE,
        org_target,
        &JudgedRepoCoverage {
            listing_complete: false,
            total_listed: 0,
            selected_count: 1,
            out_of_scope_count: 0,
            missing_selected: vec![],
            undecided: vec![],
            disabled_selected: vec![],
            in_maintenance_selected: vec![],
            no_production_branch: vec![],
        },
        Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        now,
        now,
    );
    assert_portable_replay(&cov_insuff, Outcome::InsufficientEvidence);
}

#[test]
fn ado_advsec_three_rules_treat_unlicensed_and_null_as_insufficient_never_fail() {
    let now = fixed_time();
    let target = Target {
        id: REPO_ID.to_owned(),
        name: REPO_NAME.to_owned(),
    };
    let scan_settings = Settings::defaults(rules::ADVSEC_SCANNING_PARAMS.parameters);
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

    // --- Rule 9: ado-advsec-scanning-enabled ---
    // PASS
    let scan_pass = rules::advsec_scanning_check(
        target.clone(),
        &JudgedAdvSecEnablement {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            secret_protection_enabled: Some(true),
            block_pushes: Some(true),
            code_security_last_changed: Some(now),
            secret_protection_last_changed: Some(now),
        },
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
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(false),
            secret_protection_enabled: Some(true),
            block_pushes: None,
            code_security_last_changed: None,
            secret_protection_last_changed: None,
        },
        &scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_fail, Outcome::Failed);

    // INSUFFICIENT: OutOfLicence (NOT fail!) AND null flag (NOT fail!)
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
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: None,
            secret_protection_enabled: Some(true),
            block_pushes: None,
            code_security_last_changed: None,
            secret_protection_last_changed: None,
        },
        &scan_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&scan_null, Outcome::InsufficientEvidence);

    // --- Rule 10: ado-advsec-critical-high-within-sla ---
    let fresh_crit = JudgedAdvSecAlert {
        alert_id: 1,
        alert_type: "dependency".to_owned(),
        severity: "critical".to_owned(),
        first_seen_date: Some(now - Duration::days(3)),
        validity_status: None,
    };
    let overdue_high = JudgedAdvSecAlert {
        alert_id: 2,
        alert_type: "code".to_owned(),
        severity: "high".to_owned(),
        first_seen_date: Some(now - Duration::days(45)),
        validity_status: None,
    };

    // PASS
    let vuln_pass = rules::advsec_vulns_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical_alerts: vec![fresh_crit.clone()],
            high_alerts: vec![],
        },
        &vuln_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&vuln_pass, Outcome::Passed);

    // FAIL (overdue high alert)
    let vuln_fail = rules::advsec_vulns_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::Read,
            code_security_enabled: Some(true),
            listing_complete: true,
            critical_alerts: vec![fresh_crit],
            high_alerts: vec![overdue_high],
        },
        &vuln_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&vuln_fail, Outcome::Failed);

    // INSUFFICIENT (AdvSec unlicensed -> NEVER fail, NEVER pass!)
    let vuln_unlicensed = rules::advsec_vulns_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecVulns {
            read_status: AdvSecReadStatus::OutOfLicence,
            code_security_enabled: None,
            listing_complete: true,
            critical_alerts: vec![],
            high_alerts: vec![],
        },
        &vuln_settings,
        Coverage::interrupted(false, CoverageReason::OutOfLicence),
        now,
        now,
    );
    assert_portable_replay(&vuln_unlicensed, Outcome::InsufficientEvidence);

    // --- Rule 11: ado-advsec-secret-alerts-resolved ---
    let overdue_secret = JudgedAdvSecAlert {
        alert_id: 99,
        alert_type: "secret".to_owned(),
        severity: "critical".to_owned(),
        first_seen_date: Some(now - Duration::days(5)),
        validity_status: Some("active".to_owned()),
    };

    let sec_pass = rules::advsec_secrets_check(
        WORKSPACE,
        target.clone(),
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(true),
            listing_complete: true,
            secret_alerts: vec![],
        },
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
            secret_alerts: vec![overdue_secret],
        },
        &secret_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_fail, Outcome::Failed);

    // INSUFFICIENT: Secret Protection disabled -> NEVER pass even with 0 alerts
    let sec_off = rules::advsec_secrets_check(
        WORKSPACE,
        target,
        &JudgedAdvSecSecrets {
            read_status: AdvSecReadStatus::Read,
            secret_protection_enabled: Some(false),
            listing_complete: true,
            secret_alerts: vec![],
        },
        &secret_settings,
        Coverage::complete(),
        now,
        now,
    );
    assert_portable_replay(&sec_off, Outcome::InsufficientEvidence);

    // Keep rule identity constants referenced and checked.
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
// 4. Mock HTTP Server Tests: Auth Modes, 401/203 vs 403 vs 429 Retry-After,
//    Pagination & Truncation, AdvSec/Auditing 404, Entra Group Expansion
// =============================================================================

#[tokio::test]
async fn mock_server_classifies_401_203_403_429_and_retries_within_30s() {
    let fake = FakeAdo::start().await;
    let client = fake.client(ORG).await;
    let projects_path = "/northwind/_apis/projects";

    // 401 -> Authentication
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    assert_eq!(
        client.projects().await.unwrap_err(),
        SourceError::Authentication
    );

    // 203 HTML sign-in page (Azure DevOps expired PAT behavior) -> Authentication
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::html(
            StatusCode::NON_AUTHORITATIVE_INFORMATION,
            "<html>Sign in</html>",
        ),
    );
    assert_eq!(
        client.projects().await.unwrap_err(),
        SourceError::Authentication
    );

    // 403 -> MissingPermission naming the exact missing scope!
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    match client.projects().await.unwrap_err() {
        SourceError::MissingPermission { scope, detail } => {
            assert!(scope.contains("vso.project"));
            assert!(detail.contains("vso.project"));
        }
        other => panic!("expected MissingPermission, got {other:?}"),
    }

    // 429 with Retry-After: 0 followed by 200 OK -> retries and succeeds!
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::TOO_MANY_REQUESTS, json!({}))
            .header("retry-after", "0"),
    );
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "p1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    let projects = client
        .projects()
        .await
        .expect("429 with Retry-After 0 retries and succeeds");
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "Core");

    // 429 with Retry-After: 60 (> 30s limit) -> returns RateLimited immediately without waiting!
    fake.enqueue_path(
        projects_path,
        ScriptedResponse::status_json(StatusCode::TOO_MANY_REQUESTS, json!({}))
            .header("retry-after", "60"),
    );
    assert_eq!(
        client.projects().await.unwrap_err(),
        SourceError::RateLimited {
            retry_after: Some(60)
        }
    );

    // 404 on AdvSec -> AdvSecNotEnabled (OutOfLicence), 404 on Auditing -> AuditingUnavailable
    assert_eq!(
        client.project_advsec_enablement("Core").await.unwrap_err(),
        SourceError::AdvSecNotEnabled
    );
    assert_eq!(
        client
            .audit_log_sample(fixed_time() - Duration::days(7), fixed_time())
            .await
            .unwrap_err(),
        SourceError::AuditingUnavailable
    );

    // 403 on Graph, Entitlements, Audit, AdvSec each name their specific required scopes!
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.graph_groups().await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_GRAPH
    ));
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.user_entitlements().await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_MEMBER_ENTITLEMENT
    ));
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.audit_log_sample(fixed_time() - Duration::days(1), fixed_time()).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope.contains(SCOPE_AUDIT_LOG)
    ));
    fake.set_path(
        "/northwind/Core/_apis/alert/repositories/r1/alerts",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.advsec_alerts("Core", "r1", AdvSecAlertType::Secret).await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope.contains(SCOPE_ADVSEC)
    ));
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    assert!(matches!(
        client.repositories("p1", "Core").await.unwrap_err(),
        SourceError::MissingPermission { scope, .. } if scope == SCOPE_CODE
    ));
}

#[tokio::test]
async fn mock_server_supports_managed_identity_pat_pagination_and_secret_alert_filters() {
    let fake = FakeAdo::start().await;

    // 1. Entra Managed Identity (IMDS) auth flow
    let mi_creds = Credentials {
        auth_kind: AuthKind::EntraManagedIdentity,
        tenant_id: None,
        client_id: Some("mi-client-1".to_owned()),
        secret: None,
        token_endpoint_url: Some(fake.imds_token_url()),
    };
    let mi_client = AdoClient::connect(fake.hosts(), ORG.to_owned(), &mi_creds)
        .await
        .expect("managed identity token acquired");

    // 2. PAT auth flow (HTTP Basic `:<pat>`)
    let pat_creds = Credentials {
        auth_kind: AuthKind::Pat,
        tenant_id: None,
        client_id: None,
        secret: SecretMaterial::parse("pat-sentinel-xyz"),
        token_endpoint_url: None,
    };
    let _pat_client = AdoClient::connect(fake.hosts(), ORG.to_owned(), &pat_creds)
        .await
        .expect("PAT auth header built");

    // 3. User entitlements pagination + truncation detection (totalCount > received -> PaginationGap)
    let ue_path = "/northwind/_apis/userentitlements";
    fake.enqueue_path(
        ue_path,
        ScriptedResponse::ok_json(json!({
            "items": [{"id": "u1", "accessLevel": {"status": "active"}}],
            "continuationToken": "page-2",
            "totalCount": 2
        })),
    );
    fake.enqueue_path(
        ue_path,
        ScriptedResponse::ok_json(json!({
            "items": [{"id": "u2", "accessLevel": {"status": "active"}}],
            "totalCount": 2
        })),
    );
    let listing = mi_client
        .user_entitlements()
        .await
        .expect("2 pages read cleanly");
    assert_eq!(listing.users.len(), 2);
    assert_eq!(listing.total_count, Some(2));

    // Truncated entitlements (totalCount=5, only 1 item and no continuationToken) -> PaginationGap!
    fake.enqueue_path(
        ue_path,
        ScriptedResponse::ok_json(json!({
            "items": [{"id": "u1", "accessLevel": {"status": "active"}}],
            "totalCount": 5
        })),
    );
    assert!(matches!(
        mi_client.user_entitlements().await.unwrap_err(),
        SourceError::PaginationGap { .. }
    ));

    // 4. AdvSec secret alerts: requests confidenceLevels=high & other, NO onlyDefaultBranch,
    //    and drops truncatedSecret / secret fields!
    let alert_path = "/northwind/Core/_apis/alert/repositories/r1/alerts";
    fake.enqueue_path(
        alert_path,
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
        .advsec_alerts("Core", "r1", AdvSecAlertType::Secret)
        .await
        .expect("secret alerts parsed safely");
    assert_eq!(alerts.len(), 1);
    let serialized = serde_json::to_string(&alerts).unwrap();
    assert!(!serialized.contains("SHOULD_NEVER_BE_KEPT"));

    let last_req = fake.recorded_requests().pop().unwrap();
    assert!(last_req.contains("criteria.confidenceLevels=high"));
    assert!(last_req.contains("criteria.confidenceLevels=other"));
    assert!(!last_req.contains("onlyDefaultBranch"));

    // 5. PCA Graph expansion catches nested Entra `aad` group as unexpanded (cycle-safe!)
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({
            "value": [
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
    let exp = mi_client
        .expand_collection_admins()
        .await
        .expect("PCA expansion succeeds");
    assert_eq!(exp.members.len(), 1);
    assert_eq!(exp.unexpanded_groups.len(), 1);
    assert_eq!(exp.unexpanded_groups[0].descriptor, "aadgp.secops");
}

// =============================================================================
// 5. Secret Non-Leakage, TokenSeal AAD Binding, Auth Thumbprint & Checked Math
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
fn no_secret_key_or_token_appears_in_debug_responses_receipts_or_logs() {
    let sentinel = "SUPER_SECRET_ADO_CREDENTIAL_9f8e7d6c5b4a";
    let secret = SecretMaterial::parse(sentinel).unwrap();
    let bearer = AuthHeader::bearer(sentinel).unwrap();
    let basic = AuthHeader::basic_pat(sentinel).unwrap();
    let seal = TokenSeal::fixture_seal();

    // Seal/open round-trips and enforces workspace + organization AAD binding.
    let sealed = seal.seal(WORKSPACE, ORG, &secret).expect("seal succeeds");
    assert_eq!(seal.open(WORKSPACE, ORG, &sealed), Some(secret.clone()));
    assert_eq!(seal.open("ws-other", ORG, &sealed), None);
    assert_eq!(seal.open(WORKSPACE, "other-org", &sealed), None);

    let creds = Credentials {
        auth_kind: AuthKind::EntraClientSecret,
        tenant_id: Some("tenant-1".to_owned()),
        client_id: Some("client-1".to_owned()),
        secret: Some(secret.clone()),
        token_endpoint_url: None,
    };
    let req = ConnectRequest {
        organization: ORG.to_owned(),
        auth_kind: AuthKind::Pat,
        tenant_id: None,
        client_id: None,
        secret: Some(sentinel.to_owned()),
        api_base_url: None,
        token_endpoint_url: None,
        auditing_policy_confirmed: None,
        interval_hours: Some(24),
        schedule_enabled: true,
    };

    // Capture tracing logs while logging debug representations.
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
        tracing::info!(
            ?secret,
            ?bearer,
            ?basic,
            ?seal,
            ?creds,
            ?req,
            "audit log check"
        );
    });

    let captured = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let debug_blob =
        format!("{secret:?} {bearer:?} {basic:?} {seal:?} {creds:?} {req:?} {captured}");
    assert!(
        !debug_blob.contains(sentinel),
        "credential sentinel leaked into debug/log output!"
    );
    assert!(
        !debug_blob.contains(&STANDARD.encode(format!(":{sentinel}"))),
        "base64 PAT leaked into debug/log output!"
    );
}

#[test]
fn thumbprint_validation_normalization_and_checked_arithmetic_guards() {
    // Certificate SHA-256 thumbprint calculation & invalid private key refusal
    let der = b"synthetic-public-certificate-der-bytes";
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(der)
    );
    assert!(thumbprint(&cert_pem).is_some());
    assert_eq!(
        client_assertion(
            &cert_pem,
            "client-1",
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
        ),
        Err(AuthError::Unreadable)
    );

    // Organization and URL validation
    assert!(valid_organization("northwind-corp_01"));
    assert!(!valid_organization(""));
    assert!(!valid_organization(".."));
    assert!(!valid_organization("org/inject"));
    assert!(parse_base_url("https://dev.azure.com", false).is_some());
    assert!(parse_base_url("http://127.0.0.1:8080", false).is_none());
    assert!(parse_base_url("http://127.0.0.1:8080", true).is_some());
    assert!(parse_base_url("http://evil.example.com", true).is_none());

    // Operator normalization trims, dedups, sorts, case-folds
    let norm = rules::PARAM_APPROVED_COLLECTION_ADMINS.normalized(ParamValue::Names {
        names: vec![
            "  Bob@Example.com ".to_owned(),
            "alice@example.com".to_owned(),
            "BOB@example.com".to_owned(),
        ],
    });
    assert_eq!(
        norm,
        ParamValue::Names {
            names: vec!["alice@example.com".to_owned(), "bob@example.com".to_owned(),]
        }
    );

    // Checked arithmetic overflow guard on extreme timestamps (never panics!)
    let extreme_pr = ObservedPullRequest {
        pull_request: base_pr(999, "alice", DateTime::<Utc>::MAX_UTC, vec![]),
        labels: Some(vec!["emergency".to_owned()]),
        retrospective_approval: None,
    };
    let receipt = pr_approval::evaluate_pr(
        REPO_ID,
        REPO_NAME,
        &extreme_pr,
        &pr_settings(Some("emergency"), Some(u16::MAX)),
        fixed_time(),
    );
    assert_eq!(receipt.verdict.outcome(), Outcome::InsufficientEvidence);
}
