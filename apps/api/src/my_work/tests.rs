use std::path::Path;

use axum::{Extension, Router, http::StatusCode};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::{
    access::AccessPolicy,
    capabilities::{PRESETS, Preset, UNCHANGED_INTERNAL_MEMBER},
    control_register::tests::{ORIGIN, call, sign_in},
    route_guard,
};

mod audit_follow_ups;
mod github_installation;
mod mentions;
mod operator_queue;
mod queue;
mod registers;
mod review_follow_ups;
pub(crate) mod seed;
mod setup;
mod team_queue;

const MY_WORK: &str = "/api/my-work";
const ALL_ROLES: [Role; 4] = [
    Role::Operator,
    Role::Reviewer,
    Role::Tester,
    Role::Participant,
];

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn app(pool: &PgPool, due_soon_days: Option<u16>) -> Router {
    let router = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    match due_soon_days {
        Some(days) => router.layer(Extension(DueSoonWindow(days))),
        None => router,
    }
}

async fn today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn ahead(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_add_days(Days::new(days)).unwrap()
}

fn behind(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_sub_days(Days::new(days)).unwrap()
}

/// The IDs of a controls register response, sorted.
fn control_ids(body: &Value) -> Vec<String> {
    let mut ids: Vec<String> = body["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| control["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

fn sorted(ids: &[i64]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(i64::to_string).collect();
    ids.sort();
    ids
}

/// Every item of the queue as (group, kind, title), in the order the response lists them.
fn flat(body: &Value) -> Vec<(String, String, String)> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| {
        body["groups"][group]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(move |item| {
                (
                    group.to_owned(),
                    item["kind"].as_str().unwrap().to_owned(),
                    item["title"].as_str().unwrap().to_owned(),
                )
            })
    })
    .collect()
}

fn entry(group: &str, kind: &str, title: &str) -> (String, String, String) {
    (group.to_owned(), kind.to_owned(), title.to_owned())
}

/// Every non-setup item of the queue as (group, kind, title), in the order the response lists them.
fn flat_without_setup(body: &Value) -> Vec<(String, String, String)> {
    flat(body)
        .into_iter()
        .filter(|(_, kind, _)| kind != "setup_step")
        .collect()
}

/// The kind of work of each source the member's queue reads, in source order. Two sources may give
/// one kind of work to different members, so each source is found by its own items.
fn offered_kinds(member: &access::Member) -> Vec<&'static str> {
    let sql = queue_sql(member, Rows::Grouped);
    SOURCES
        .iter()
        .filter(|source| sql.contains(&format!("FROM ({}) item", (source.items)())))
        .map(|source| source.kind.as_str())
        .collect()
}

#[test]
fn every_member_has_work_and_receives_only_the_sources_that_ask_them() {
    let operators = PRESETS
        .iter()
        .map(std::slice::from_ref)
        .chain([UNCHANGED_INTERNAL_MEMBER.as_slice()])
        .map(|presets| access::Member::new("w", "m", Role::Operator, presets));
    let externals = ALL_ROLES
        .into_iter()
        .filter(|role| *role != Role::Operator)
        .map(|role| access::Member::new("w", "m", role, &[]));
    for member in operators.chain(externals) {
        let offered = offered_kinds(&member);
        let asking: Vec<&str> = SOURCES
            .iter()
            .filter(|source| source.asks.admits(&member))
            .map(|source| source.kind.as_str())
            .collect();
        assert_eq!(offered, asking, "{member:?}");
        assert!(!offered.is_empty(), "{member:?}");
    }
}

#[test]
fn a_control_owner_is_asked_only_for_their_reviews_and_the_work_assigned_to_them() {
    let owner = access::Member::new("w", "m", Role::Operator, &[Preset::ControlOwner]);
    assert_eq!(
        offered_kinds(&owner),
        [
            "control_review",
            "evidence_request",
            "remediation_task",
            "policy_acknowledgement",
            "risk_owner_acceptance",
            "corrective_action",
            "setup_evidence",
            "data_subject_request",
            "training",
            "mention",
            "ad_hoc_task",
        ]
    );
}

#[test]
fn a_check_waiting_for_follow_up_asks_only_members_whose_follow_up_the_api_admits() {
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let routes = crate::api_routes(&policy);
    let requirement = |method: &str, path: &str| {
        routes
            .declared()
            .iter()
            .find(|route| route.method.as_str() == method && route.path == path)
            .and_then(|route| route.requirement.admits())
            .unwrap_or_else(|| panic!("{method} {path} is declared for members"))
    };
    // A failed or insufficient check is followed up by a remediation task; an expired exception
    // by a new exception or a remediation task; auditor follow-ups and per-control setup rows by
    // their respective record actions.
    for (kind, method, path) in [
        (WorkKind::FailedCheck, "POST", "/remediations"),
        (WorkKind::InsufficientEvidence, "POST", "/remediations"),
        (
            WorkKind::ExpiredException,
            "POST",
            "/checks/{id}/exceptions",
        ),
        (WorkKind::ExpiredException, "POST", "/remediations"),
        (
            WorkKind::ReviewFollowUp,
            "POST",
            "/checks/{id}/review/follow-ups/{follow_up_id}/responses",
        ),
        (
            WorkKind::SetupEvidence,
            "POST",
            "/controls/{id}/evidence-items/{item}/documents",
        ),
        (
            WorkKind::SetupPolicy,
            "POST",
            "/program/policies/{id}/controls",
        ),
        (
            WorkKind::RiskOwnerAcceptance,
            "POST",
            "/program/risks/{id}/owner-acceptance",
        ),
        (
            WorkKind::PolicyAcknowledgementsOverdue,
            "POST",
            "/program/policies/{id}/distribution/rounds/{round_id}/remind",
        ),
        (
            WorkKind::PolicyAcknowledgementRenewal,
            "POST",
            "/program/policies/{id}/distribution/rounds",
        ),
        (WorkKind::Training, "POST", "/trainings/{id}/complete"),
    ] {
        let source = SOURCES
            .iter()
            .find(|source| source.kind.as_str() == kind.as_str())
            .unwrap();
        assert_eq!(
            source.asks,
            requirement(method, path),
            "{} asks whom {method} {path} admits",
            kind.as_str()
        );
    }
    // SetupStep has two disjoint sources: program steps (MANAGE_PROGRAM) and the connector step
    // (ADMINISTER). Check every matching source instead of only the first.
    let setup_steps: Vec<_> = SOURCES
        .iter()
        .filter(|source| source.kind.as_str() == WorkKind::SetupStep.as_str())
        .collect();
    assert_eq!(setup_steps.len(), 2);
    assert_eq!(
        setup_steps
            .iter()
            .map(|source| source.asks)
            .collect::<Vec<_>>(),
        [
            requirement("POST", "/program/scope"),
            requirement("POST", "/connectors/github/verify"),
        ]
    );
}

#[test]
fn work_whose_owner_can_no_longer_do_it_asks_only_members_whose_reassignment_the_api_admits() {
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let routes = crate::api_routes(&policy);
    let requirement = |method: &str, path: &str| {
        routes
            .declared()
            .iter()
            .find(|route| route.method.as_str() == method && route.path == path)
            .and_then(|route| route.requirement.admits())
            .unwrap_or_else(|| panic!("{method} {path} is declared for members"))
    };
    // Each of these kinds has the owner's own work first and, last, the work of an owner who may
    // no longer do it, which goes to the members who may give it a new owner.
    for (kind, method, path) in [
        (
            WorkKind::EvidenceRequest,
            "POST",
            "/controls/{id}/evidence-requests/{evidence_request_id}/reassign",
        ),
        (WorkKind::RemediationTask, "POST", "/remediations"),
    ] {
        let sources: Vec<_> = SOURCES
            .iter()
            .filter(|source| source.kind.as_str() == kind.as_str())
            .collect();
        assert!(sources.len() >= 2, "{}", kind.as_str());
        assert_eq!(
            sources[sources.len() - 1].asks,
            requirement(method, path),
            "{} without an owner asks whom {method} {path} admits",
            kind.as_str()
        );
    }
    // Between them, a fix its assignee recorded waits for the members who may verify it.
    let remediation: Vec<_> = SOURCES
        .iter()
        .filter(|source| source.kind.as_str() == WorkKind::RemediationTask.as_str())
        .collect();
    assert_eq!(remediation.len(), 3);
    assert_eq!(
        remediation[1].asks,
        requirement("POST", "/remediations/{id}/verify")
    );
}

#[test]
fn register_sources_ask_only_members_whose_target_routes_admit_them() {
    let policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let routes = crate::api_routes(&policy);
    let requirement = |method: &str, path: &str| {
        routes
            .declared()
            .iter()
            .find(|route| route.method.as_str() == method && route.path == path)
            .and_then(|route| route.requirement.admits())
            .unwrap_or_else(|| panic!("{method} {path} is declared for members"))
    };
    let source_for = |kind: WorkKind| {
        let matching: Vec<_> = SOURCES
            .iter()
            .filter(|source| source.kind.as_str() == kind.as_str())
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "{} has exactly one registered source",
            kind.as_str()
        );
        matching[0]
    };

    for (kind, method, path) in [
        (
            WorkKind::ProcessingActivity,
            "GET",
            "/processing-activities/{id}",
        ),
        (
            WorkKind::ProcessingActivity,
            "POST",
            "/processing-activities/{id}/reviews",
        ),
        (WorkKind::Vulnerability, "POST", "/vulnerabilities/{id}/fix"),
        (WorkKind::ChangeRecord, "PUT", "/changes/{id}"),
        (WorkKind::ChangeRecord, "POST", "/changes/{id}/submit"),
        (WorkKind::SecurityIncident, "PUT", "/incidents/{id}/breach"),
        (
            WorkKind::IncidentFollowUp,
            "POST",
            "/incidents/{id}/follow-ups/{follow_up_id}/complete",
        ),
        (WorkKind::IncidentFollowUp, "GET", "/incidents/follow-ups"),
    ] {
        let source = source_for(kind);
        assert_eq!(
            source.asks,
            requirement(method, path),
            "{} asks whom {method} {path} admits",
            kind.as_str()
        );
    }

    // DSR_OWNERS matches READ_DATA_SUBJECT_REQUESTS for internal capabilities while excluding
    // read-only external reviewers.
    let dsr_source = source_for(WorkKind::DataSubjectRequest);
    let dsr_get = requirement("GET", "/data-subject-requests/{id}");
    assert_eq!(dsr_source.asks.internal, dsr_get.internal);
    assert!(dsr_source.asks.external.is_empty());

    // Exhaustive zero-403 invariant: every member asked by any of the six register sources is
    // admitted by its target GET route.
    let operators = PRESETS
        .iter()
        .map(std::slice::from_ref)
        .chain([UNCHANGED_INTERNAL_MEMBER.as_slice()])
        .map(|presets| access::Member::new("w", "m", Role::Operator, presets));
    let externals = ALL_ROLES
        .into_iter()
        .filter(|role| *role != Role::Operator)
        .map(|role| access::Member::new("w", "m", role, &[]));
    let members: Vec<_> = operators.chain(externals).collect();

    for (kind, get_path) in [
        (WorkKind::ProcessingActivity, "/processing-activities/{id}"),
        (WorkKind::DataSubjectRequest, "/data-subject-requests/{id}"),
        (WorkKind::Vulnerability, "/vulnerabilities/{id}"),
        (WorkKind::ChangeRecord, "/changes/{id}"),
        (WorkKind::SecurityIncident, "/incidents/{id}"),
        (WorkKind::IncidentFollowUp, "/incidents/{id}"),
    ] {
        let source = source_for(kind);
        let get_route = requirement("GET", get_path);
        for member in &members {
            if source.asks.admits(member) {
                assert!(
                    get_route.admits(member),
                    "{} asked {member:?}, whom GET {get_path} refuses",
                    kind.as_str()
                );
            }
        }
    }
}

#[test]
fn a_contributor_is_asked_only_for_the_requests_and_tasks_assigned_to_them() {
    let contributor = access::Member::new("w", "m", Role::Operator, &[Preset::Contributor]);
    assert_eq!(
        offered_kinds(&contributor),
        [
            "evidence_request",
            "remediation_task",
            "policy_acknowledgement",
            "risk_owner_acceptance",
            "corrective_action",
            "training",
            "mention",
            "ad_hoc_task",
        ]
    );
    let administrator = access::Member::new("w", "m", Role::Operator, &[Preset::Administrator]);
    assert_eq!(
        offered_kinds(&administrator),
        [
            "policy_acknowledgement",
            "risk_owner_acceptance",
            "connector_attention",
            "setup_step",
            "data_subject_request",
            "training",
            "mention",
        ]
    );
    let unchanged = access::Member::new("w", "m", Role::Operator, &UNCHANGED_INTERNAL_MEMBER);
    assert_eq!(
        offered_kinds(&unchanged).len(),
        SOURCES
            .iter()
            .filter(|source| source.asks.internal != route_guard::Internal::Nobody)
            .count()
    );
}

#[test]
fn an_approver_is_asked_only_for_approval_items_and_owned_risk_acceptances() {
    let approver = access::Member::new("w", "m", Role::Operator, &[Preset::Approver]);
    assert_eq!(
        offered_kinds(&approver),
        [
            "exception_decision",
            "policy_acknowledgement",
            "policy_approval",
            "risk_acceptance_decision",
            "risk_owner_acceptance",
            "training",
            "mention",
        ]
    );
}
