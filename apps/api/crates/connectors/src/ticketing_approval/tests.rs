use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};

use super::*;
use crate::connector_contract::{CoverageReason, CoverageState};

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
fn rule_version_supports_emergency_settings_rejects_v1_with_any_emergency_parameter() {
    let v1 = "example.rule@1";
    let v2 = "example.rule@2";

    for (ver, lbl, d, want) in [
        (v1, None, None, true),
        (v1, Some("emergency"), None, false),
        (v1, Some(""), None, false),
        (v1, None, Some(0), false),
        (v1, Some("emergency"), Some(7), false),
        (v2, None, None, true),
        (v2, Some("emergency"), Some(7), true),
        (v2, None, Some(0), true),
    ] {
        let got = rule_version_supports_emergency_settings(ver, v1, lbl, d);
        assert_eq!(got, want, "{ver} / {lbl:?} / {d:?}");
    }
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
