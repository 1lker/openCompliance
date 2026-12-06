//! The setup checklist: one ordered list that takes a new workspace from an empty program to a
//! first audit. Every step is counted from the records the workspace already keeps, never ticked
//! by hand, so a step is done exactly when its records say so and turns back when they change.
//!
//! The stages, in order:
//! - **Frameworks and scope:** a framework is active; program scope records a system, an
//!   organizational entity and an environment in scope today; the newest Statement of
//!   Applicability names every control.
//! - **Controls and owners:** every requirement of each active framework has a mapped control;
//!   every control's owner may still own it.
//! - **Policies:** the policies each active framework's readiness counts are in force.
//! - **Evidence:** the required evidence documents each active framework's readiness counts are
//!   collected.
//! - **People:** every acknowledgement assigned for a policy revision in force is recorded.
//!   Training has no source yet.
//! - **Systems:** every connector that is set up has completed a run and is not failing or
//!   degraded.
//! - **Vendors:** every vendor in the register that has not ended has a tier.
//! - **Risks:** every risk has a likelihood, an impact and a treatment. Approving a risk has no
//!   source yet.
//! - **Audit:** an engagement that was not revoked has an auditor on its team.
//!
//! The policies and evidence counts are the readiness parts of the framework page, read through
//! [`readiness::of_pack`], so the two never disagree. A step whose source has not shipped is
//! `not_available`: it is never counted as done and never holds the checklist open.

use axum::{Extension, Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    config::DueSoonWindow,
    connector_coverage::{
        ConnectorState, GoogleWorkspaceConfig,
        routes::{Configs, coverage},
    },
    control_register::{CONTROL_OWNERS, current_control_definitions},
    framework_packs::{Origin, REQUIREMENT_IS_SECTION, catalogue, readiness},
    test_catalog_routes::{
        AwsConfig, AzureConfig, EntraConfig, GoogleCloudConfig, OktaConfig, RipplingConfig,
    },
};

/// The kinds of program scope entry: system, organizational entity and environment.
const SCOPE_KINDS: i64 = 3;

/// The stages of the checklist, in the order a first audit takes them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SetupChecklistStageKey)]
pub enum StageKey {
    FrameworksAndScope,
    ControlsAndOwners,
    Policies,
    Evidence,
    People,
    Systems,
    Vendors,
    Risks,
    Audit,
}

/// One step of a stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SetupChecklistStepKey)]
pub enum StepKey {
    /// Active frameworks out of the packs the workspace can activate; done with one active.
    FrameworksActive,
    /// Scope kinds (system, entity, environment) with an entry in scope today, out of three.
    ScopeRecorded,
    /// Controls the newest Statement of Applicability names, out of every control.
    ApplicabilityRecorded,
    /// Per active framework: requirements with a mapped control, out of its requirements.
    RequirementsMapped,
    /// Controls whose owner may still own them, out of every control.
    OwnersAssigned,
    /// Per active framework: the readiness policies part, in force out of counted.
    PoliciesInForce,
    /// Per active framework: the readiness evidence documents part, collected out of required.
    EvidenceCollected,
    /// Acknowledgements recorded, out of those assigned for a policy revision in force.
    PoliciesAcknowledged,
    /// Training records; no source yet.
    TrainingCompleted,
    /// Connectors set up that completed a run and are neither failing nor degraded, out of the
    /// connectors set up.
    ConnectorsWorking,
    /// Vendors with a tier, out of the vendors that have not ended.
    VendorsTiered,
    /// Risks with a likelihood, an impact and a treatment, out of every risk.
    RisksAssessed,
    /// Approval of a risk or its treatment; no source yet.
    RisksApproved,
    /// Engagements not revoked with an auditor on the team, out of engagements not revoked;
    /// done with one.
    AuditorInvited,
}

/// Where a step stands. It comes from the records, never from a tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SetupChecklistStepState)]
pub enum StepState {
    Done,
    ToDo,
    /// The product does not record what the step needs yet. Never counted as done, and never
    /// holds the checklist open.
    NotAvailable,
}

/// An active framework a count belongs to.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SetupChecklistFramework)]
pub struct Framework {
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
}

/// One count of a step: `done` out of `total`, for the workspace or for one active framework.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SetupChecklistCount)]
pub struct Count {
    /// The active framework the count is for; absent for a count over the workspace.
    #[serde(skip_serializing_if = "Option::is_none")]
    framework: Option<Framework>,
    done: i64,
    total: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SetupChecklistStep)]
pub struct Step {
    key: StepKey,
    state: StepState,
    /// One count for a step over the workspace, one per active framework for a step a framework
    /// judges (none while no framework is active), and none for a step that is not available.
    counts: Vec<Count>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SetupChecklistStage)]
pub struct Stage {
    key: StageKey,
    steps: Vec<Step>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetupChecklist {
    access: Member,
    /// When the server counted the records.
    as_of: DateTime<Utc>,
    /// Every step that is available is done.
    complete: bool,
    stages: Vec<Stage>,
}

/// An active framework with its requirements and those with a mapped control.
#[derive(FromRow)]
struct ActivePack {
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
    requirements: i64,
    mapped: i64,
}

/// An active framework with its readiness parts for policies and evidence documents, each as
/// (done, total).
struct JudgedPack {
    pack: ActivePack,
    policies: (i64, i64),
    documents: (i64, i64),
}

/// What the checklist counts in the records, before the rules turn it into steps.
#[derive(Default)]
struct Counted {
    available_packs: i64,
    packs: Vec<JudgedPack>,
    scope_kinds: i64,
    controls: i64,
    in_statement: i64,
    owned: i64,
    assigned: i64,
    acknowledged: i64,
    connectors: i64,
    connectors_working: i64,
    vendors: i64,
    tiered: i64,
    risks: i64,
    assessed: i64,
    engagements: i64,
    with_auditor: i64,
}

fn count(done: i64, total: i64) -> Count {
    Count {
        framework: None,
        done,
        total,
    }
}

/// A step over the workspace that is done when every record it counts is done, and there is one.
fn every(key: StepKey, done: i64, total: i64) -> Step {
    Step {
        key,
        state: if total > 0 && done == total {
            StepState::Done
        } else {
            StepState::ToDo
        },
        counts: vec![count(done, total)],
    }
}

/// A step over the workspace that is done once one record it counts is done.
fn one(key: StepKey, done: i64, total: i64) -> Step {
    Step {
        key,
        state: if done > 0 {
            StepState::Done
        } else {
            StepState::ToDo
        },
        counts: vec![count(done, total)],
    }
}

/// A step each active framework judges: done when it is done for every one, and one is active.
fn per_framework(key: StepKey, counts: Vec<Count>) -> Step {
    let done = !counts.is_empty() && counts.iter().all(|count| count.done == count.total);
    Step {
        key,
        state: if done {
            StepState::Done
        } else {
            StepState::ToDo
        },
        counts,
    }
}

fn not_available(key: StepKey) -> Step {
    Step {
        key,
        state: StepState::NotAvailable,
        counts: Vec::new(),
    }
}

fn stages(counted: &Counted) -> Vec<Stage> {
    let framework_counts = |part: fn(&JudgedPack) -> (i64, i64)| {
        counted
            .packs
            .iter()
            .map(|entry| {
                let (done, total) = part(entry);
                Count {
                    framework: Some(Framework {
                        origin: entry.pack.origin,
                        framework: entry.pack.framework.clone(),
                        edition: entry.pack.edition.clone(),
                        name: entry.pack.name.clone(),
                    }),
                    done,
                    total,
                }
            })
            .collect::<Vec<_>>()
    };
    vec![
        Stage {
            key: StageKey::FrameworksAndScope,
            steps: vec![
                one(
                    StepKey::FrameworksActive,
                    counted.packs.len() as i64,
                    counted.available_packs,
                ),
                Step {
                    key: StepKey::ScopeRecorded,
                    state: if counted.scope_kinds == SCOPE_KINDS {
                        StepState::Done
                    } else {
                        StepState::ToDo
                    },
                    counts: vec![count(counted.scope_kinds, SCOPE_KINDS)],
                },
                every(
                    StepKey::ApplicabilityRecorded,
                    counted.in_statement,
                    counted.controls,
                ),
            ],
        },
        Stage {
            key: StageKey::ControlsAndOwners,
            steps: vec![
                per_framework(
                    StepKey::RequirementsMapped,
                    framework_counts(|entry| (entry.pack.mapped, entry.pack.requirements)),
                ),
                every(StepKey::OwnersAssigned, counted.owned, counted.controls),
            ],
        },
        Stage {
            key: StageKey::Policies,
            steps: vec![per_framework(
                StepKey::PoliciesInForce,
                framework_counts(|entry| entry.policies),
            )],
        },
        Stage {
            key: StageKey::Evidence,
            steps: vec![per_framework(
                StepKey::EvidenceCollected,
                framework_counts(|entry| entry.documents),
            )],
        },
        Stage {
            key: StageKey::People,
            steps: vec![
                every(
                    StepKey::PoliciesAcknowledged,
                    counted.acknowledged,
                    counted.assigned,
                ),
                not_available(StepKey::TrainingCompleted),
            ],
        },
        Stage {
            key: StageKey::Systems,
            steps: vec![every(
                StepKey::ConnectorsWorking,
                counted.connectors_working,
                counted.connectors,
            )],
        },
        Stage {
            key: StageKey::Vendors,
            steps: vec![every(
                StepKey::VendorsTiered,
                counted.tiered,
                counted.vendors,
            )],
        },
        Stage {
            key: StageKey::Risks,
            steps: vec![
                every(StepKey::RisksAssessed, counted.assessed, counted.risks),
                not_available(StepKey::RisksApproved),
            ],
        },
        Stage {
            key: StageKey::Audit,
            steps: vec![one(
                StepKey::AuditorInvited,
                counted.with_auditor,
                counted.engagements,
            )],
        },
    ]
}

/// Whether every step that is available is done.
fn complete(stages: &[Stage]) -> bool {
    stages
        .iter()
        .flat_map(|stage| &stage.steps)
        .all(|step| step.state != StepState::ToDo)
}

/// Reads one row of counts.
async fn pair(
    connection: &mut PgConnection,
    sql: &str,
    workspace: &str,
) -> Result<(i64, i64), ApiFailure> {
    sqlx::query_as::<_, (i64, i64)>(sql)
        .bind(workspace)
        .fetch_one(connection)
        .await
        .map_err(access::unavailable)
}

/// Counts the records each step reads, in the member's workspace.
async fn count_records(
    connection: &mut PgConnection,
    member: &Member,
    window: Option<DueSoonWindow>,
) -> Result<Counted, ApiFailure> {
    let workspace = member.workspace_id.as_str();
    let custom: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_packs WHERE workspace_id = $1 AND origin = 'custom'",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let active = sqlx::query_as::<_, ActivePack>(&format!(
        "SELECT p.origin, p.framework, p.edition, p.name,
                (SELECT count(*) FROM framework_pack_requirements r
                 WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
                   AND NOT {REQUIREMENT_IS_SECTION}) AS requirements,
                (SELECT count(*) FROM framework_pack_requirements r
                 WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
                   AND NOT {REQUIREMENT_IS_SECTION}
                   AND EXISTS (
                       SELECT 1 FROM framework_requirement_mappings m
                       WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                   )) AS mapped
         FROM framework_packs p
         JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON latest.active
         WHERE p.workspace_id = $1
         ORDER BY p.id"
    ))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mut packs = Vec::with_capacity(active.len());
    for pack in active {
        let judged = readiness::of_pack(
            connection,
            member,
            pack.origin,
            &pack.framework,
            &pack.edition,
            window,
        )
        .await?;
        let (policies, documents) = judged
            .map(|report| (report.policies_in_force(), report.documents_collected()))
            .unwrap_or_default();
        packs.push(JudgedPack {
            pack,
            policies,
            documents,
        });
    }
    let scope_kinds: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT entry.kind) FROM program_scope_entries entry
         WHERE entry.workspace_id = $1 AND program_scope_entry_active(entry.workspace_id, entry.id)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let (owned, controls) = pair(
        connection,
        &format!(
            "SELECT count(*) FILTER (WHERE EXISTS (
                        SELECT 1 FROM workspace_members owner
                        WHERE owner.workspace_id = $1
                          AND owner.member_id = control.definition->>'ownerMemberId'
                          AND {owners}
                    )),
                    count(*)
             FROM ({controls}) control",
            owners = CONTROL_OWNERS.member_sql("owner"),
            controls = current_control_definitions(),
        ),
        workspace,
    )
    .await?;
    let in_statement: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM applicability_statement_entries entry
         WHERE entry.workspace_id = $1
           AND entry.statement_id = (
               SELECT max(statement.id) FROM program_applicability_statements statement
               WHERE statement.workspace_id = $1
           )",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let (acknowledged, assigned) = pair(
        connection,
        "SELECT count(ack.assignment_id), count(*)
         FROM policy_acknowledgement_grants live
         JOIN program_policy_revision_lifecycle lifecycle
           ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
            = (live.workspace_id, live.policy_id, live.revision)
          AND lifecycle.state = 'in_force'
         LEFT JOIN policy_acknowledgements ack
           ON (ack.workspace_id, ack.assignment_id) = (live.workspace_id, live.assignment_id)
         WHERE live.workspace_id = $1",
        workspace,
    )
    .await?;
    let (tiered, vendors) = pair(
        connection,
        "SELECT count(*) FILTER (WHERE vendor.tier IS NOT NULL), count(*)
         FROM vendor_current vendor
         WHERE vendor.workspace_id = $1 AND vendor.status <> 'ended'",
        workspace,
    )
    .await?;
    let (assessed, risks) = pair(
        connection,
        "SELECT count(*) FILTER (WHERE latest.likelihood IS NOT NULL AND latest.impact IS NOT NULL
                                   AND latest.treatment_strategy IS NOT NULL),
                count(*)
         FROM program_risks risk
         CROSS JOIN LATERAL (
             SELECT snapshot.likelihood, snapshot.impact, snapshot.treatment_strategy
             FROM program_risk_snapshots snapshot
             WHERE (snapshot.workspace_id, snapshot.risk_id) = (risk.workspace_id, risk.id)
             ORDER BY snapshot.revision DESC LIMIT 1
         ) latest
         WHERE risk.workspace_id = $1",
        workspace,
    )
    .await?;
    let (with_auditor, engagements) = pair(
        connection,
        "SELECT count(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM audit_engagement_reviewers reviewer
                    WHERE (reviewer.workspace_id, reviewer.engagement_id) = (engagement.workspace_id, engagement.id)
                      AND reviewer.removed_at IS NULL
                )),
                count(*)
         FROM audit_engagements engagement
         WHERE engagement.workspace_id = $1 AND engagement.revoked_at IS NULL",
        workspace,
    )
    .await?;
    Ok(Counted {
        available_packs: catalogue::all().len() as i64 + custom,
        packs,
        scope_kinds,
        controls,
        in_statement,
        owned,
        assigned,
        acknowledged,
        vendors,
        tiered,
        risks,
        assessed,
        engagements,
        with_auditor,
        ..Counted::default()
    })
}

#[utoipa::path(
    get,
    path = "/api/workspace/setup-checklist",
    operation_id = "readSetupChecklist",
    responses(
        (status = 200, description = "Each stage of a first audit with its steps, every step counted from the workspace's records: done out of total, for the workspace or for each active framework, and whether it is done, to do or not available yet", body = SetupChecklist),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "The checklist could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn read(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    okta: OktaConfig,
    google_workspace: GoogleWorkspaceConfig,
    entra: EntraConfig,
    rippling: RipplingConfig,
    headers: HeaderMap,
) -> Result<Json<SetupChecklist>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let as_of: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
    let mut counted =
        count_records(&mut tx, &member, window.map(|Extension(window)| window)).await?;
    let connectors = coverage(
        &state,
        &mut tx,
        member.clone(),
        Configs {
            google_cloud,
            azure,
            aws,
            okta,
            google_workspace,
            entra,
            rippling,
        },
    )
    .await?;
    for (_, connector) in connectors.connector_states() {
        if connector != ConnectorState::NotSetUp {
            counted.connectors += 1;
            if connector == ConnectorState::Healthy {
                counted.connectors_working += 1;
            }
        }
    }
    tx.commit().await.map_err(access::unavailable)?;
    let stages = stages(&counted);
    Ok(Json(SetupChecklist {
        access: member,
        as_of,
        complete: complete(&stages),
        stages,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(counted: &Counted) -> Vec<(StepKey, StepState)> {
        stages(counted)
            .into_iter()
            .flat_map(|stage| stage.steps)
            .map(|step| (step.key, step.state))
            .collect()
    }

    #[test]
    fn an_empty_workspace_has_every_available_step_to_do_and_is_not_complete() {
        let counted = Counted {
            available_packs: 12,
            ..Counted::default()
        };
        let all = stages(&counted);
        assert!(!complete(&all));
        for (key, state) in states(&counted) {
            let expected = match key {
                StepKey::TrainingCompleted | StepKey::RisksApproved => StepState::NotAvailable,
                _ => StepState::ToDo,
            };
            assert_eq!(state, expected, "{key:?}");
        }
        // A step a framework judges has no count while none is active.
        let mapped = all
            .iter()
            .flat_map(|stage| &stage.steps)
            .find(|step| step.key == StepKey::RequirementsMapped)
            .unwrap();
        assert!(mapped.counts.is_empty());
    }

    #[test]
    fn steps_that_are_not_available_never_hold_the_checklist_open() {
        let pack = || ActivePack {
            origin: Origin::Shipped,
            framework: "aicpa-soc2-security".to_owned(),
            edition: "2017".to_owned(),
            name: "SOC 2".to_owned(),
            requirements: 33,
            mapped: 33,
        };
        let judged = || JudgedPack {
            pack: pack(),
            policies: (12, 12),
            documents: (34, 34),
        };
        let counted = Counted {
            available_packs: 12,
            packs: vec![judged()],
            scope_kinds: SCOPE_KINDS,
            controls: 62,
            in_statement: 62,
            owned: 62,
            assigned: 4,
            acknowledged: 4,
            connectors: 1,
            connectors_working: 1,
            vendors: 2,
            tiered: 2,
            risks: 3,
            assessed: 3,
            engagements: 1,
            with_auditor: 1,
        };
        assert!(complete(&stages(&counted)));
        // One acknowledgement still assigned holds it open again.
        let open = Counted {
            acknowledged: 3,
            packs: vec![judged()],
            ..counted
        };
        assert!(!complete(&stages(&open)));
    }
}
