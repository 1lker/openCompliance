use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};

use super::*;
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState, Observation,
    Outcome as ContractOutcome, Provider, RuleIdentity, Target, portable,
};

fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&Utc)
}

fn days(n: i64) -> Duration {
    Duration::try_days(n).unwrap()
}

fn secs(n: i64) -> Duration {
    Duration::try_seconds(n).unwrap()
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| normalize_token(value)).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestActor {
    id: String,
    name: Option<String>,
}

impl TestActor {
    fn new(id: &str, name: Option<&str>) -> Self {
        Self {
            id: id.to_owned(),
            name: name.map(str::to_owned),
        }
    }
}

impl TicketingActor for TestActor {
    fn actor_id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

#[test]
fn normalization_overlap_and_label_matching_helpers() {
    assert_eq!(normalize_token("  Done \t "), "done");
    assert_eq!(
        normalize_names(&[
            " Done ".to_owned(),
            "approved".to_owned(),
            "DONE".to_owned(),
            "   ".to_owned(),
        ]),
        vec!["approved".to_owned(), "done".to_owned()]
    );
    assert_eq!(
        normalize_optional_label(Some(" Emergency ")),
        Some("emergency".to_owned())
    );
    assert_eq!(normalize_optional_label(Some("   ")), Some(String::new()));
    assert_eq!(normalize_optional_label(None), None);

    let approved = vec!["Approved".to_owned(), "Done".to_owned()];
    let implemented = vec![" done ".to_owned(), "Released".to_owned()];
    assert_eq!(
        overlapping_tokens(Some(&approved), Some(&implemented)),
        vec!["done".to_owned()]
    );
    assert!(overlapping_tokens(None, Some(&implemented)).is_empty());

    let labels = vec!["prod".to_owned(), " Emergency ".to_owned()];
    assert_eq!(
        matched_emergency_label(&labels, Some("emergency")),
        Some("emergency")
    );
    assert_eq!(matched_emergency_label(&labels, Some("sev1")), None);
    assert_eq!(matched_emergency_label(&labels, Some("   ")), None);
    assert_eq!(matched_emergency_label(&labels, None), None);

    let mut list = vec!["a".to_owned()];
    push_unique(&mut list, "a");
    push_unique(&mut list, "b");
    assert_eq!(list, vec!["a".to_owned(), "b".to_owned()]);

    let mut count = 0u32;
    checked_inc(&mut count).unwrap();
    assert_eq!(count, 1);
    let mut max = u32::MAX;
    assert_eq!(checked_inc(&mut max), Err(TicketingOverflow));

    let at = ts("2026-12-06T10:00:00Z");
    assert_eq!(when(None), "none");
    assert_eq!(when(Some(at)), "6 Dec 2026, 10:00 UTC");
    assert_eq!(window_from_days(at, Some(7)), Some(at - days(7)));
    assert_eq!(window_from_days(at, None), None);

    assert_eq!(truncate_chars("  hello  ", 5), "hello");
    assert_eq!(truncate_chars("abcdef", 4), "abc…");

    let named = TestActor::new("u-1", Some(" Alice "));
    let blank_name = TestActor::new("u-2", Some("   "));
    assert_eq!(format_actor(Some(&named)), "Alice (u-1)");
    assert_eq!(format_actor(Some(&blank_name)), "u-2");
    assert_eq!(format_actor::<TestActor>(None), "unknown");
}

#[test]
fn rule_version_supports_emergency_settings_rejects_v1_with_any_emergency_parameter() {
    let v1 = "example.rule@1";
    let v2 = "example.rule@2";

    assert!(rule_version_supports_emergency_settings(v1, v1, None, None));
    assert!(!rule_version_supports_emergency_settings(
        v1,
        v1,
        Some("emergency"),
        None,
    ));
    assert!(!rule_version_supports_emergency_settings(
        v1,
        v1,
        Some(""),
        None,
    ));
    assert!(!rule_version_supports_emergency_settings(
        v1,
        v1,
        None,
        Some(0),
    ));
    assert!(!rule_version_supports_emergency_settings(
        v1,
        v1,
        Some("emergency"),
        Some(7),
    ));

    assert!(rule_version_supports_emergency_settings(v2, v1, None, None));
    assert!(rule_version_supports_emergency_settings(
        v2,
        v1,
        Some("emergency"),
        Some(7),
    ));
    assert!(rule_version_supports_emergency_settings(
        v2,
        v1,
        None,
        Some(0),
    ));
}

#[test]
fn settings_block_coverage_distinguishes_legacy_and_current_modes() {
    let overlap_only_v2 = settings_block_coverage(
        false,
        None,
        false,
        true,
        OverlapCoverageMode::OverlappingSettings,
    );
    assert_eq!(overlap_only_v2.state(), CoverageState::Unknown);
    assert_eq!(
        overlap_only_v2.reasons(),
        &[CoverageReason::OverlappingSettings]
    );

    let both_v2 = settings_block_coverage(
        true,
        Some(CoverageReason::SourceUnavailable),
        true,
        true,
        OverlapCoverageMode::OverlappingSettings,
    );
    assert_eq!(both_v2.state(), CoverageState::Partial);
    assert_eq!(
        both_v2.reasons(),
        &[
            CoverageReason::SourceUnavailable,
            CoverageReason::SettingNotSet,
            CoverageReason::OverlappingSettings,
        ]
    );

    let overlap_only_v1 = settings_block_coverage(
        false,
        None,
        false,
        true,
        OverlapCoverageMode::LegacySettingNotSet,
    );
    assert_eq!(overlap_only_v1.state(), CoverageState::Unknown);
    assert_eq!(overlap_only_v1.reasons(), &[CoverageReason::SettingNotSet]);

    let both_v1 = settings_block_coverage(
        true,
        Some(CoverageReason::SourceUnavailable),
        true,
        true,
        OverlapCoverageMode::LegacySettingNotSet,
    );
    assert_eq!(both_v1.state(), CoverageState::Partial);
    assert_eq!(
        both_v1.reasons(),
        &[
            CoverageReason::SourceUnavailable,
            CoverageReason::SettingNotSet,
        ]
    );

    let rebuilt = rebuilt_coverage(both_v2.state(), both_v2.reasons());
    assert_eq!(rebuilt, both_v2);
}

#[test]
fn retrospective_window_boundaries_superseded_closure_and_reasons() {
    let day0 = ts("2026-12-01T10:00:00Z");
    let day2 = day0 + days(2);
    let day3 = day0 + days(3);
    let day4 = day0 + days(4);
    let day7 = day0 + days(7);

    let normal = RetrospectiveWindow::new(day0, 7, None).unwrap();
    assert_eq!(normal.deadline, day7);
    assert_eq!(normal.approval_upper, day7);
    assert!(!normal.superseded_by_reimpl);
    assert!(!normal.closed_before_deadline());
    assert!(normal.is_open(day0));
    assert!(normal.is_open(day7));
    assert!(!normal.is_open(day7 + secs(1)));

    let superseded = RetrospectiveWindow::new(day0, 7, Some(day2)).unwrap();
    assert_eq!(superseded.deadline, day7);
    assert_eq!(superseded.approval_upper, day2);
    assert!(superseded.superseded_by_reimpl);
    assert!(superseded.closed_before_deadline());
    // Degenerate boundary observed_at == next_impl <= deadline must be closed (never pending).
    assert!(!superseded.is_open(day2));
    assert!(!superseded.is_open(day4));
    assert!(!superseded.is_open(day7));

    let superseded_at_deadline = RetrospectiveWindow::new(day0, 7, Some(day7)).unwrap();
    assert_eq!(superseded_at_deadline.approval_upper, day7);
    assert!(superseded_at_deadline.superseded_by_reimpl);
    assert!(!superseded_at_deadline.closed_before_deadline());
    assert!(!superseded_at_deadline.is_open(day7));

    let late_after_deadline = superseded.late_approval_reason(
        "ticket",
        "emergency",
        "independent Jira Service Management approval",
        day7 + secs(1),
    );
    assert!(late_after_deadline.contains("only after the retrospective approval deadline"));
    assert!(late_after_deadline.contains(&when(Some(day7))));

    let late_after_reimpl = superseded.late_approval_reason(
        "ticket",
        "emergency",
        "independent Jira Service Management approval",
        day3,
    );
    assert!(late_after_reimpl.contains("only after the ticket was re-implemented"));
    assert!(late_after_reimpl.contains(&when(Some(day2))));
    assert!(late_after_reimpl.contains(&when(Some(day7))));
    assert!(!late_after_reimpl.contains("only after the retrospective approval deadline"));

    let closed_before_reason = superseded.closed_window_reason(
        "ticket",
        "emergency",
        day4,
        "without an independent Jira Service Management approval.",
    );
    assert!(closed_before_reason.contains("re-implemented"));
    assert!(closed_before_reason.contains(&when(Some(day2))));
    assert!(closed_before_reason.contains(&when(Some(day7))));
    assert!(!closed_before_reason.contains("passed its retrospective approval deadline"));

    let closed_at_deadline_reason = superseded_at_deadline.closed_window_reason(
        "ticket",
        "emergency",
        day7,
        "without an independent Jira Service Management approval.",
    );
    assert!(closed_at_deadline_reason.contains("re-implemented at the retrospective deadline"));
    assert!(!closed_at_deadline_reason.contains("passed its retrospective approval deadline"));

    let expired_reason = normal.closed_window_reason(
        "ticket",
        "emergency",
        day7 + secs(1),
        "without an independent Jira Service Management approval.",
    );
    assert!(expired_reason.contains("passed its retrospective approval deadline"));
    assert!(expired_reason.contains(&when(Some(day7))));
}

#[test]
fn retrospective_window_next_impl_after_deadline_and_zero_day_window() {
    let day0 = ts("2026-12-01T10:00:00Z");
    let day2 = day0 + days(2);
    let day3 = day0 + days(3);
    let day5 = day0 + days(5);

    // Re-implementation strictly after the policy deadline does not supersede the cycle.
    let after_deadline = RetrospectiveWindow::new(day0, 3, Some(day5)).unwrap();
    assert_eq!(after_deadline.deadline, day3);
    assert_eq!(after_deadline.approval_upper, day3);
    assert!(!after_deadline.superseded_by_reimpl);
    assert!(!after_deadline.closed_before_deadline());
    assert!(after_deadline.is_open(day2));
    assert!(after_deadline.is_open(day3));
    assert!(!after_deadline.is_open(day3 + secs(1)));
    let reason = after_deadline.closed_window_reason(
        "ticket",
        "emergency",
        day2,
        "without an independent approval.",
    );
    assert!(
        reason.contains("passed its retrospective approval deadline"),
        "expected policy-deadline wording when next_impl > deadline: {reason}"
    );
    assert!(
        !reason.contains("re-implemented"),
        "must not claim re-implementation closed window when next_impl > deadline: {reason}"
    );

    // Zero-day retrospective window: deadline == implemented_at.
    let zero_no_reimpl = RetrospectiveWindow::new(day0, 0, None).unwrap();
    assert_eq!(zero_no_reimpl.deadline, day0);
    assert_eq!(zero_no_reimpl.approval_upper, day0);
    assert!(!zero_no_reimpl.superseded_by_reimpl);
    assert!(zero_no_reimpl.is_open(day0));
    assert!(!zero_no_reimpl.is_open(day0 + secs(1)));

    let zero_reimpl_after = RetrospectiveWindow::new(day0, 0, Some(day0 + secs(1))).unwrap();
    assert_eq!(zero_reimpl_after.deadline, day0);
    assert_eq!(zero_reimpl_after.approval_upper, day0);
    assert!(!zero_reimpl_after.superseded_by_reimpl);
    assert!(zero_reimpl_after.is_open(day0));
    assert!(!zero_reimpl_after.is_open(day0 + secs(1)));
    let zero_after_reason = zero_reimpl_after.closed_window_reason(
        "ticket",
        "emergency",
        day0,
        "without an independent approval.",
    );
    assert!(zero_after_reason.contains("passed its retrospective approval deadline"));
    assert!(!zero_after_reason.contains("re-implemented"));

    let zero_reimpl_at_deadline = RetrospectiveWindow::new(day0, 0, Some(day0)).unwrap();
    assert_eq!(zero_reimpl_at_deadline.deadline, day0);
    assert_eq!(zero_reimpl_at_deadline.approval_upper, day0);
    assert!(zero_reimpl_at_deadline.superseded_by_reimpl);
    assert!(!zero_reimpl_at_deadline.is_open(day0));
    let zero_at_reason = zero_reimpl_at_deadline.closed_window_reason(
        "ticket",
        "emergency",
        day0,
        "without an independent approval.",
    );
    assert!(zero_at_reason.contains("re-implemented at the retrospective deadline"));
}

#[test]
fn emergency_lookback_and_parameters_cover_window_invariants() {
    let emg = Some("emergency");
    let sev1 = Some("sev1");
    assert_eq!(effective_collection_days(None, emg, Some(7)), None);
    assert_eq!(effective_collection_days(Some(7), None, None), Some(7));
    assert_eq!(effective_collection_days(Some(7), emg, None), Some(7));
    assert_eq!(effective_collection_days(Some(7), None, Some(7)), Some(7));
    assert_eq!(
        effective_collection_days(Some(7), Some("   "), Some(7)),
        Some(7)
    );
    assert_eq!(effective_collection_days(Some(7), emg, Some(7)), Some(14));

    // Stored 30d non-emergency does NOT cover 30d + 3d = 33d, DOES cover 27d + 3d = 30d.
    assert!(!parameters_cover_window(30, None, None, 30, emg, Some(3)));
    assert!(parameters_cover_window(30, None, None, 27, emg, Some(3)));

    // Changing emergency_label invalidates coverage when req_effective > stored_days.
    assert!(!parameters_cover_window(7, sev1, Some(7), 7, emg, Some(7)));
    // Changing emergency_label stays covered when req_effective <= stored_days (all tickets read).
    assert!(parameters_cover_window(7, sev1, Some(7), 5, emg, Some(2)));
    // Matching label (case-insensitive) with narrower/equal effective window is covered.
    let upper = Some("EMERGENCY");
    assert!(parameters_cover_window(7, emg, Some(7), 7, upper, Some(5)));
    assert!(!parameters_cover_window(7, emg, Some(7), 7, emg, Some(8)));
    // Non-emergency lookback widening is never covered even if stored_effective was larger.
    assert!(!parameters_cover_window(7, emg, Some(7), 8, None, None));
    assert!(parameters_cover_window(7, emg, Some(7), 7, None, None));
}

#[test]
fn should_retain_extended_cycle_covers_every_partition_branch() {
    let obs = ts("2026-12-11T10:00:00Z");
    let standard_start = obs - days(7); // 2026-12-04
    let candidate_start = standard_start - days(7); // 2026-11-27
    let in_extended = obs - days(9); // 2026-12-02: deadline = 2026-12-09 >= standard_start
    let active = EmergencyPolicy::Active {
        matched_label: "emergency",
        window: days(7),
        observed_at: obs,
    };

    // Standard in-window cycles are always retained regardless of standing.
    assert!(
        should_retain_extended_cycle(
            standard_start,
            SharedStanding::Approved,
            Some(standard_start - secs(60)),
            standard_start,
            &active,
        )
        .unwrap()
    );

    // Cycles strictly older than obs - (L + R) are excluded even when failed.
    for standing in [SharedStanding::Unapproved, SharedStanding::SelfApproved] {
        assert!(
            !should_retain_extended_cycle(
                candidate_start - secs(1),
                standing,
                None,
                standard_start,
                &active,
            )
            .unwrap()
        );
    }

    // Non-active policies never extend before standard_window_start.
    for inactive_policy in [
        EmergencyPolicy::Inactive,
        EmergencyPolicy::MissingLabel,
        EmergencyPolicy::MissingDays {
            matched_label: "emergency",
        },
    ] {
        assert!(
            !should_retain_extended_cycle(
                in_extended,
                SharedStanding::Unapproved,
                None,
                standard_start,
                &inactive_policy,
            )
            .unwrap()
        );
    }

    // Extended band [obs - (L + R), obs - L) under Active:
    // Pre-approved and strictly pre-window retrospectively approved cycles are dropped.
    assert!(
        !should_retain_extended_cycle(
            in_extended,
            SharedStanding::Approved,
            Some(in_extended - secs(60)),
            standard_start,
            &active,
        )
        .unwrap()
    );
    assert!(
        !should_retain_extended_cycle(
            in_extended,
            SharedStanding::RetrospectivelyApproved,
            Some(standard_start - secs(1)),
            standard_start,
            &active,
        )
        .unwrap()
    );

    // In-window retrospective approval (approval_at >= standard_start) and missing timestamp stay.
    assert!(
        should_retain_extended_cycle(
            in_extended,
            SharedStanding::RetrospectivelyApproved,
            Some(standard_start),
            standard_start,
            &active,
        )
        .unwrap()
    );
    assert!(
        should_retain_extended_cycle(
            in_extended,
            SharedStanding::RetrospectivelyApproved,
            None,
            standard_start,
            &active,
        )
        .unwrap()
    );

    // Pending, all failures, and undecided standings stay retained (including exact lower edge).
    for standing in [
        SharedStanding::EmergencyApprovalPending,
        SharedStanding::Unapproved,
        SharedStanding::SelfApproved,
        SharedStanding::ApprovedAfterImplementation,
        SharedStanding::ApproverIdentityMissing,
        SharedStanding::UnreadableHistory,
        SharedStanding::SettingNotSet,
    ] {
        assert!(
            should_retain_extended_cycle(candidate_start, standing, None, standard_start, &active)
                .unwrap()
        );
    }
}

#[test]
fn evaluate_workflow_cycles_change_emergency_and_reopened_scenarios() {
    let req = TestActor::new("req-1", Some("Alice"));
    let peer = TestActor::new("peer-2", Some("Bob"));
    let approved_states = set(&["Approved"]);
    let day0 = ts("2026-12-01T10:00:00Z");
    let day1 = day0 + days(1);
    let day2 = day0 + days(2);
    let day3 = day0 + days(3);
    let day4 = day0 + days(4);
    let day7 = day0 + days(7);

    // 1. Standard pre-implementation approval preserves tool-specific copy.
    let pre_transitions = [WorkflowTransition {
        created_at: day0 - secs(60),
        from_state: Some("In Review"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    let jira_ok = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &pre_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0 - days(7),
        emergency: EmergencyPolicy::Inactive,
        domain: ApprovalDomain::Change,
        copy: &JIRA_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(jira_ok.standing, SharedStanding::Approved);
    assert_eq!(jira_ok.approver, Some(peer.clone()));
    assert_eq!(
        jira_ok.reason,
        "Approved via Jira workflow status transition by someone other than the requester before implementation."
    );

    let linear_ok = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &pre_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0 - days(7),
        emergency: EmergencyPolicy::Inactive,
        domain: ApprovalDomain::Change,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(linear_ok.standing, SharedStanding::Approved);
    assert_eq!(
        linear_ok.reason,
        "Transitioned into an approved Linear workflow state by someone other than the creator before implementation."
    );

    // 2. Emergency exact deadline boundary: approval_at == deadline passes, +1s fails.
    let at_deadline = [WorkflowTransition {
        created_at: day7,
        from_state: Some("Done"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    let retro_ok = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &at_deadline,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: day7,
        },
        domain: ApprovalDomain::Change,
        copy: &JIRA_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(retro_ok.standing, SharedStanding::RetrospectivelyApproved);
    assert_eq!(retro_ok.retrospective_deadline, Some(day7));

    let past_deadline = [WorkflowTransition {
        created_at: day7 + secs(1),
        from_state: Some("Done"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    let retro_late = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &past_deadline,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: day7 + secs(10),
        },
        domain: ApprovalDomain::Change,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        retro_late.standing,
        SharedStanding::ApprovedAfterImplementation
    );
    let late_reason = &retro_late.reason;
    assert!(late_reason.contains("only after the retrospective approval deadline"));

    // 3. Self-approved emergency ticket: pending inside window, SelfApproved past deadline.
    let self_transitions = [WorkflowTransition {
        created_at: day1,
        from_state: Some("Done"),
        to_state: Some("Approved"),
        actor: Some(&req),
    }];
    let self_pending = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &self_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: day7,
        },
        domain: ApprovalDomain::Change,
        copy: &JIRA_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        self_pending.standing,
        SharedStanding::EmergencyApprovalPending
    );

    let self_expired = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &self_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: day7 + secs(1),
        },
        domain: ApprovalDomain::Change,
        copy: &JIRA_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(self_expired.standing, SharedStanding::SelfApproved);
    assert_eq!(self_expired.approver, Some(req.clone()));

    // 4. Reopened emergency ticket fails immediately (both on Day 4 and degenerate boundary Day 2).
    let reopened_transitions = [WorkflowTransition {
        created_at: day3,
        from_state: Some("Done"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    for observed_at in [day2, day4] {
        let outcome = evaluate_workflow_cycles(&WorkflowCycleInput {
            transitions: &reopened_transitions,
            approved_states: &approved_states,
            requester_id: "req-1",
            entries: &[day0, day2],
            first_candidate_idx: 0,
            standard_window_start: day0,
            emergency: EmergencyPolicy::Active {
                matched_label: "emergency",
                window: days(7),
                observed_at,
            },
            domain: ApprovalDomain::Change,
            copy: &JIRA_WORKFLOW_COPY,
        })
        .unwrap()
        .unwrap();
        assert_eq!(outcome.standing, SharedStanding::Unapproved);
        assert_eq!(outcome.implemented_at, day0);
        assert_eq!(outcome.retrospective_deadline, Some(day7));
        assert!(outcome.reason.contains("re-implemented"));
        assert!(outcome.reason.contains(&when(Some(day2))));
        let reason = &outcome.reason;
        assert!(!reason.contains("passed its retrospective approval deadline"));
    }

    // 5. Extended-window retention in evaluate_workflow_cycles (L = 7, R = 7, obs = day0 + 10d).
    let obs_day10 = day0 + days(10);
    let std_day3 = obs_day10 - days(7);
    let dropped_pre_approved = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &pre_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: std_day3,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: obs_day10,
        },
        domain: ApprovalDomain::Change,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap();
    assert!(dropped_pre_approved.is_none());

    let retro_day2 = [WorkflowTransition {
        created_at: day2,
        from_state: Some("Done"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    let dropped_pre_window_retro = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &retro_day2,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: std_day3,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: obs_day10,
        },
        domain: ApprovalDomain::Change,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap();
    assert!(dropped_pre_window_retro.is_none());

    let retained_failure = evaluate_workflow_cycles::<TestActor>(&WorkflowCycleInput {
        transitions: &[],
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: std_day3,
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: obs_day10,
        },
        domain: ApprovalDomain::Change,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(retained_failure.standing, SharedStanding::Unapproved);
    assert_eq!(retained_failure.retrospective_deadline, Some(day7));
}

#[test]
fn evaluate_workflow_cycles_access_request_disables_emergency_strictly() {
    let req = TestActor::new("req-1", Some("Alice"));
    let peer = TestActor::new("peer-2", Some("Bob"));
    let approved_states = set(&["Approved"]);
    let day0 = ts("2026-12-01T10:00:00Z");
    let day1 = day0 + days(1);

    let (matched, policy) = resolve_emergency_policy(
        &["emergency".to_owned()],
        Some("emergency"),
        Some(7),
        day1,
        ApprovalDomain::AccessRequest,
    )
    .unwrap();
    assert_eq!(matched, None);
    assert_eq!(policy, EmergencyPolicy::Inactive);

    // Even if EmergencyPolicy::Active is passed directly, AccessRequest ignores it and fails with
    // ApprovedAfterGrant.
    let late_grant_transitions = [WorkflowTransition {
        created_at: day1,
        from_state: Some("Access Granted"),
        to_state: Some("Approved"),
        actor: Some(&peer),
    }];
    let after_grant = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &late_grant_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0 - days(7),
        emergency: EmergencyPolicy::Active {
            matched_label: "emergency",
            window: days(7),
            observed_at: day1,
        },
        domain: ApprovalDomain::AccessRequest,
        copy: &JIRA_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(after_grant.standing, SharedStanding::ApprovedAfterGrant);
    assert_eq!(after_grant.retrospective_deadline, None);
    assert_eq!(
        after_grant.reason,
        "Approved via Jira workflow status transition only after the ticket reached an access-granted status."
    );

    let self_grant_transitions = [WorkflowTransition {
        created_at: day0 - secs(60),
        from_state: Some("In Review"),
        to_state: Some("Approved"),
        actor: Some(&req),
    }];
    let self_approved = evaluate_workflow_cycles(&WorkflowCycleInput {
        transitions: &self_grant_transitions,
        approved_states: &approved_states,
        requester_id: "req-1",
        entries: &[day0],
        first_candidate_idx: 0,
        standard_window_start: day0 - days(7),
        emergency: EmergencyPolicy::Inactive,
        domain: ApprovalDomain::AccessRequest,
        copy: &LINEAR_WORKFLOW_COPY,
    })
    .unwrap()
    .unwrap();
    assert_eq!(self_approved.standing, SharedStanding::SelfApproved);
    assert_eq!(
        self_approved.reason,
        "Self-approved by the issue creator before access was granted; an independent approver is required."
    );
}

#[test]
fn target_state_entries_and_reopen_helpers_handle_direct_creation_and_reopens() {
    let target = set(&["Done"]);
    let approved = set(&["Approved"]);
    let t0 = ts("2026-12-01T10:00:00Z");
    let t1 = t0 + days(1);
    let t2 = t0 + days(2);

    let transitions: [WorkflowTransition<'_, TestActor>; 2] = [
        WorkflowTransition {
            created_at: t1,
            from_state: Some("Done"),
            to_state: Some("In Progress"),
            actor: None,
        },
        WorkflowTransition {
            created_at: t2,
            from_state: Some("In Progress"),
            to_state: Some("Done"),
            actor: None,
        },
    ];
    assert!(workflow::created_in_target_state(&transitions, &target));
    assert!(has_target_state_or_transition(
        &transitions,
        "Done",
        &target
    ));
    assert_eq!(
        target_state_entries(&transitions, "Done", None, Some(t0), &target),
        Some(vec![t0, t2])
    );
    assert_eq!(
        target_state_entries(&transitions, "Done", None, None, &target),
        None
    );
    assert_eq!(
        first_reopen_exit_between(&transitions, &target, t0, t2),
        Some(t1)
    );
    assert!(has_target_entry_since(
        &transitions,
        "Done",
        None,
        Some(t0),
        &target,
        Some(t2)
    ));
    let later = t2 + secs(1);
    assert!(!has_target_entry_since(
        &transitions,
        "Done",
        None,
        Some(t0),
        &target,
        Some(later)
    ));

    // Fallback uses completed_at before created_at when sitting in target state with no history.
    let empty: [WorkflowTransition<'_, TestActor>; 0] = [];
    assert_eq!(
        target_state_entries(&empty, "Done", Some(t1), Some(t0), &target),
        Some(vec![t1])
    );
    assert_eq!(
        target_state_entries(&empty, "Done", None, Some(t0), &target),
        Some(vec![t0])
    );

    let self_loop: WorkflowTransition<'_, TestActor> = WorkflowTransition {
        created_at: t1,
        from_state: Some("Approved"),
        to_state: Some("approved"),
        actor: None,
    };
    assert!(!workflow::is_approval_transition(&self_loop, &approved));
}

#[test]
fn fit_portable_observations_binary_searches_within_64kib_budget() {
    const TEST_RULE: RuleIdentity = RuleIdentity {
        id: "example.ticketing-fit",
        version: "example.ticketing-fit@1",
        provider: Provider::Jira,
        permissions: &["read:jira-work"],
        check_prefix: "example-ticketing-fit",
        record_addressed: true,
        title: "Example ticketing fit rule",
        statement: "Tests portable observation fitting.",
    };

    let at = ts("2026-12-06T10:00:00Z");
    let build = |kept: usize| {
        let observations: Vec<Observation> = (0..kept)
            .map(|i| Observation {
                key: format!("ticket-{i:04}"),
                label: format!("CHG-{i:04} — Change ticket"),
                detail: "x".repeat(400),
                source: "Jira Cloud API".to_owned(),
                observed_at: at,
            })
            .collect();
        CheckResult::new(
            Collection {
                rule: TEST_RULE,
                target: Target {
                    id: "site-1".to_owned(),
                    name: "Example site".to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["issues".to_owned()],
                    window_from: Some(at - days(7)),
                    as_of: at,
                    collector_version: "example@1",
                    started_at: at,
                    finished_at: at,
                },
                coverage: Coverage::complete(),
            },
            ContractOutcome::Passed,
            observations,
            "Example summary".to_owned(),
        )
    };

    let empty = fit_portable_observations("northwind", 0, build);
    assert!(empty.observations().is_empty());
    assert!(portable::fits("northwind", &empty));

    let small = fit_portable_observations("northwind", 3, build);
    assert_eq!(small.observations().len(), 3);
    assert!(portable::fits("northwind", &small));

    let total = 300;
    assert!(!portable::fits("northwind", &build(total)));
    let fitted = fit_portable_observations("northwind", total, build);
    let kept = fitted.observations().len();
    assert!(kept > 0 && kept < total);
    assert!(portable::fits("northwind", &fitted));
    assert!(!portable::fits("northwind", &build(kept + 1)));
}

#[test]
fn judged_counts_consistency_and_outcomes() {
    let unjudged_clean = ChangeJudgedCounts::default();
    assert!(judged_change_consistent(&unjudged_clean));
    assert_eq!(
        judged_change_outcome(
            &unjudged_clean,
            ChangeOutcomeContext {
                has_blocking_or_overlap: false,
                emergency_label_set: false,
                retrospective_days_set: false,
                has_approved_workflow_states: true,
            },
        ),
        Some(ContractOutcome::InsufficientEvidence)
    );

    // Forged retrospective counts when emergency settings are not both configured are rejected.
    let forged_retro = ChangeJudgedCounts {
        judged: true,
        sampled_tickets: 1,
        retrospectively_approved: 1,
        ..ChangeJudgedCounts::default()
    };
    assert_eq!(
        judged_change_outcome(
            &forged_retro,
            ChangeOutcomeContext {
                has_blocking_or_overlap: false,
                emergency_label_set: false,
                retrospective_days_set: false,
                has_approved_workflow_states: true,
            },
        ),
        None
    );

    // Jira workflow tickets without approved_statuses must be accounted for in undecided.
    let missing_approved_invalid = ChangeJudgedCounts {
        judged: true,
        sampled_tickets: 1,
        approved: 1,
        rule_counts: Some(ApprovalRuleCounts {
            jsm_approval_tickets: 0,
            workflow_transition_tickets: 1,
        }),
        ..ChangeJudgedCounts::default()
    };
    assert_eq!(
        judged_change_outcome(
            &missing_approved_invalid,
            ChangeOutcomeContext {
                has_blocking_or_overlap: false,
                emergency_label_set: false,
                retrospective_days_set: false,
                has_approved_workflow_states: false,
            },
        ),
        None
    );

    let access_failed = AccessJudgedCounts {
        judged: true,
        sampled_tickets: 2,
        approved: 1,
        approved_after_grant: 1,
        rule_counts: Some(ApprovalRuleCounts {
            jsm_approval_tickets: 1,
            workflow_transition_tickets: 1,
        }),
        ..AccessJudgedCounts::default()
    };
    assert_eq!(
        judged_access_outcome(
            &access_failed,
            AccessOutcomeContext {
                has_blocking_or_overlap: false,
                has_approved_workflow_states: true,
            },
        ),
        Some(ContractOutcome::Failed)
    );

    let access_passed = AccessJudgedCounts {
        judged: true,
        sampled_tickets: 1,
        approved: 1,
        ..AccessJudgedCounts::default()
    };
    assert_eq!(
        judged_access_outcome(
            &access_passed,
            AccessOutcomeContext {
                has_blocking_or_overlap: false,
                has_approved_workflow_states: true,
            },
        ),
        Some(ContractOutcome::Passed)
    );
}
