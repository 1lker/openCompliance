//! The setup checklist: one ordered list that takes a new workspace from an empty program to a
//! first audit. Every step is counted from the records the workspace already keeps, never ticked
//! by hand, so a step is done exactly when its records say so and turns back when they change.
//!
//! The stages, in order:
//! - **Frameworks and scope:** a framework is active; program scope records a system, an
//!   organizational entity and an environment in scope today; the newest Statement of
//!   Applicability names every control.
//! - **Controls and owners:** every requirement of each active framework has a mapped control;
//!   every program responsibility has a holder who still belongs to the workspace; every
//!   control's owner may still own it; every applicable control has its next review date.
//! - **Policies:** the policies each active framework's readiness counts are in force.
//! - **Evidence:** the required evidence documents each active framework's readiness counts are
//!   collected.
//! - **People:** every acknowledgement assigned for a policy revision in force is recorded.
//!   Every person assigned a training holds a completion that stands today.
//! - **Systems:** every connector that is set up has completed a run and is not failing or
//!   degraded.
//! - **Vendors:** every vendor in the register that has not ended has a tier.
//! - **Risks:** every risk has a likelihood, an impact and a treatment. Every risk the workspace
//!   chose to accept has an approved acceptance that is not past its review date.
//! - **Audit:** an engagement that was not revoked has an auditor on its team. The auditor's
//!   request list is the auditor's own work and many auditors keep it elsewhere, so it is not
//!   counted.
//!
//! The policies and evidence counts are the readiness parts of the framework page, read through
//! [`readiness::policies_and_documents`], so the two never disagree. A step is done only when it counts at least
//! one record and every record it counts is done: nothing to count is never done. A step that asks
//! nothing of the workspace is `not_available`: trainings while nobody is assigned one, risk
//! approvals while no risk is accepted, and the auditor's request list. It is never counted as done
//! and never holds the checklist open.
//!
//! Each done count is read in the same statement as the total it is out of, so a write that lands
//! during the read never makes a count read more done than total.

use axum::{Extension, Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use std::collections::BTreeSet;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    config::DueSoonWindow,
    connector_coverage::{
        ConnectorState, GoogleWorkspaceConfig,
        routes::{Configs, connector_states},
    },
    control_register::{
        CONTROL_OWNERS, current_control_definitions, date_overdue,
        responsibilities::{self, ResponsibilityKey},
        reviews::review_due_on,
    },
    errors,
    framework_packs::{
        Origin, REQUIREMENT_IS_SECTION, catalogue, families,
        readiness::{self, PolicyAndDocumentCounts},
    },
    test_catalog_routes::{
        AwsConfig, AzureConfig, EntraConfig, GoogleCloudConfig, JumpcloudConfig, OktaConfig,
        PlatformConfigs, RipplingConfig,
    },
};

/// The kinds of program scope entry: system, organizational entity and environment.
pub(crate) const SCOPE_KINDS: i64 = 3;

/// Days after its first framework activation in which a workspace's next setup step may lead Home.
/// Some steps never finish in a workspace with no vendor, risk, connector or auditor, so the lead
/// ends by time as well.
const SETUP_LEAD_DAYS: i32 = 90;

/// The program responsibilities every workspace has.
pub(crate) const RESPONSIBILITIES: i64 = ResponsibilityKey::ALL.len() as i64;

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
    /// Program responsibilities with a holder who still belongs to the workspace, out of every
    /// responsibility.
    ResponsibilitiesAssigned,
    /// Controls whose owner may still own them, out of every control.
    OwnersAssigned,
    /// Applicable controls with a next review date, out of every applicable control.
    ReviewsScheduled,
    /// Per active framework: the readiness policies part, in force out of counted.
    PoliciesInForce,
    /// Per active framework: the readiness evidence documents part, collected out of required.
    EvidenceCollected,
    /// Acknowledgements recorded, out of those assigned for a policy revision in force.
    PoliciesAcknowledged,
    /// People assigned a training whose completion stands today, out of those assigned one and not
    /// excluded, each training counted on its own; not available while nobody is assigned one.
    TrainingCompleted,
    /// Connectors set up that completed a run and are neither failing nor degraded, out of the
    /// connectors set up.
    ConnectorsWorking,
    /// Vendors with a tier, out of the vendors that have not ended.
    VendorsTiered,
    /// Open risks with a likelihood, an impact and a treatment, out of every open risk.
    RisksAssessed,
    /// Open risks treated by acceptance whose current revision has an approved acceptance not past
    /// its review date, out of the open risks treated by acceptance; not available without one.
    RisksApproved,
    /// Engagements not revoked with an auditor on the team, out of engagements not revoked;
    /// done with one.
    AuditorInvited,
    /// The auditor's request list for an engagement; not counted.
    AuditorRequestListReady,
}

impl StepKey {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FrameworksActive => "frameworks_active",
            Self::ScopeRecorded => "scope_recorded",
            Self::ApplicabilityRecorded => "applicability_recorded",
            Self::RequirementsMapped => "requirements_mapped",
            Self::ResponsibilitiesAssigned => "responsibilities_assigned",
            Self::OwnersAssigned => "owners_assigned",
            Self::ReviewsScheduled => "reviews_scheduled",
            Self::PoliciesInForce => "policies_in_force",
            Self::EvidenceCollected => "evidence_collected",
            Self::PoliciesAcknowledged => "policies_acknowledged",
            Self::TrainingCompleted => "training_completed",
            Self::ConnectorsWorking => "connectors_working",
            Self::VendorsTiered => "vendors_tiered",
            Self::RisksAssessed => "risks_assessed",
            Self::RisksApproved => "risks_approved",
            Self::AuditorInvited => "auditor_invited",
            Self::AuditorRequestListReady => "auditor_request_list_ready",
        }
    }
}

/// Where a step stands. It comes from the records, never from a tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SetupChecklistStepState)]
pub enum StepState {
    Done,
    ToDo,
    /// The step asks nothing of this workspace. Never counted as done, and never holds the
    /// checklist open.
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
    /// Whether the next open step may lead Home. It stops once the workspace has had an auditor on
    /// an engagement, the last step, or 90 days after it first activated a framework, and never
    /// starts again, however many steps later reopen.
    leads_home: bool,
    stages: Vec<Stage>,
}

/// An active framework with its requirements and those with a mapped control.
#[derive(FromRow)]
pub(crate) struct ActivePack {
    pub(crate) origin: Origin,
    pub(crate) framework: String,
    pub(crate) edition: String,
    pub(crate) name: String,
    pub(crate) requirements: i64,
    pub(crate) mapped: i64,
}

/// A row of the active packs' read: the pack, and the custom packs the workspace has.
#[derive(FromRow)]
struct ActivePackRow {
    #[sqlx(flatten)]
    pack: ActivePack,
    custom_packs: i64,
}

/// The controls' counts, from one statement so each done count is out of its own total.
#[derive(FromRow)]
struct ControlCounts {
    owned: i64,
    controls: i64,
    in_statement: i64,
    scheduled: i64,
    applicable: i64,
}

/// An active framework with its readiness parts for policies and evidence documents, each as
/// (done, total).
pub(crate) struct JudgedPack {
    pub(crate) pack: ActivePack,
    pub(crate) policies: (i64, i64),
    pub(crate) documents: (i64, i64),
}

/// What the checklist counts in the records, before the rules turn it into steps.
#[derive(Default)]
pub(crate) struct Counted {
    pub(crate) available_packs: i64,
    pub(crate) active_packs: i64,
    pub(crate) packs: Vec<JudgedPack>,
    pub(crate) scope_kinds: i64,
    pub(crate) controls: i64,
    pub(crate) in_statement: i64,
    pub(crate) owned: i64,
    /// Program responsibilities with a holder, out of [`RESPONSIBILITIES`].
    pub(crate) responsibilities_held: i64,
    pub(crate) applicable: i64,
    pub(crate) scheduled: i64,
    pub(crate) assigned: i64,
    pub(crate) acknowledged: i64,
    pub(crate) trainings_assigned: i64,
    pub(crate) trainings_completed: i64,
    pub(crate) connectors: i64,
    pub(crate) connectors_working: i64,
    pub(crate) vendors: i64,
    pub(crate) tiered: i64,
    pub(crate) risks: i64,
    pub(crate) assessed: i64,
    pub(crate) accepted_risks: i64,
    pub(crate) approved_risks: i64,
    pub(crate) engagements: i64,
    pub(crate) with_auditor: i64,
}

/// An active pack with its readiness parts for policies and evidence documents. A pack whose
/// readiness no longer reads, because it was deactivated after the active packs were listed, is
/// left out rather than counted as nothing to do.
fn judged(pack: ActivePack, parts: Option<((i64, i64), (i64, i64))>) -> Option<JudgedPack> {
    parts.map(|(policies, documents)| JudgedPack {
        pack,
        policies,
        documents,
    })
}

/// Keeps only the packs whose readiness still reads, and counts those as the active packs so
/// `frameworks_active` and the per-framework steps never disagree when a pack is skipped mid-read.
fn judge_packs(
    rows: impl IntoIterator<Item = (ActivePack, Option<PolicyAndDocumentCounts>)>,
) -> (i64, Vec<JudgedPack>) {
    let packs: Vec<JudgedPack> = rows
        .into_iter()
        .filter_map(|(pack, parts)| judged(pack, parts))
        .collect();
    (frameworks(packs.iter().map(|entry| &entry.pack)), packs)
}

/// How many frameworks the packs are: the parts of a framework shipped in parts (SOC 2) count once.
fn frameworks<'a>(packs: impl IntoIterator<Item = &'a ActivePack>) -> i64 {
    packs
        .into_iter()
        .map(|pack| families::framework_key(pack.origin, &pack.framework, &pack.edition))
        .collect::<BTreeSet<_>>()
        .len() as i64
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

/// [`every`], for a step a workspace may not need: not available while there is nothing to count.
fn every_if_any(key: StepKey, done: i64, total: i64) -> Step {
    if total == 0 {
        return not_available(key);
    }
    every(key, done, total)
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

/// A step each active framework judges: done when one is active and, for every one, it counts at
/// least one record and every record it counts is done.
fn per_framework(key: StepKey, counts: Vec<Count>) -> Step {
    let done = !counts.is_empty()
        && counts
            .iter()
            .all(|count| count.total > 0 && count.done == count.total);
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
    // One count per framework: the parts of a framework shipped in parts (SOC 2) are summed
    // under its name, as its first part.
    let framework_counts = |part: fn(&JudgedPack) -> (i64, i64)| {
        let mut counts: Vec<(String, Count)> = Vec::new();
        for entry in &counted.packs {
            let (done, total) = part(entry);
            let pack = &entry.pack;
            let key = families::framework_key(pack.origin, &pack.framework, &pack.edition);
            if let Some((_, listed)) = counts.iter_mut().find(|(listed, _)| *listed == key) {
                listed.done += done;
                listed.total += total;
                continue;
            }
            let name = families::family_of(pack.origin, &pack.framework)
                .map_or_else(|| pack.name.clone(), |family| family.name.to_owned());
            counts.push((
                key,
                Count {
                    framework: Some(Framework {
                        origin: pack.origin,
                        framework: pack.framework.clone(),
                        edition: pack.edition.clone(),
                        name,
                    }),
                    done,
                    total,
                },
            ));
        }
        counts
            .into_iter()
            .map(|(_, count)| count)
            .collect::<Vec<_>>()
    };
    vec![
        Stage {
            key: StageKey::FrameworksAndScope,
            steps: vec![
                one(
                    StepKey::FrameworksActive,
                    counted.active_packs,
                    counted.available_packs,
                ),
                every(StepKey::ScopeRecorded, counted.scope_kinds, SCOPE_KINDS),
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
                every(
                    StepKey::ResponsibilitiesAssigned,
                    counted.responsibilities_held,
                    RESPONSIBILITIES,
                ),
                every(StepKey::OwnersAssigned, counted.owned, counted.controls),
                every(
                    StepKey::ReviewsScheduled,
                    counted.scheduled,
                    counted.applicable,
                ),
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
                every_if_any(
                    StepKey::TrainingCompleted,
                    counted.trainings_completed,
                    counted.trainings_assigned,
                ),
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
                every_if_any(
                    StepKey::RisksApproved,
                    counted.approved_risks,
                    counted.accepted_risks,
                ),
            ],
        },
        Stage {
            key: StageKey::Audit,
            steps: vec![
                one(
                    StepKey::AuditorInvited,
                    counted.with_auditor,
                    counted.engagements,
                ),
                not_available(StepKey::AuditorRequestListReady),
            ],
        },
    ]
}

/// Connectors that completed a run and are neither failing nor degraded, out of the connectors
/// set up.
pub(crate) fn working(states: impl Iterator<Item = ConnectorState>) -> (i64, i64) {
    states
        .filter(|state| *state != ConnectorState::NotSetUp)
        .fold((0, 0), |(working, set_up), state| {
            (
                working + i64::from(state == ConnectorState::Healthy),
                set_up + 1,
            )
        })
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
) -> Result<(i64, i64), AppError> {
    sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Counts the records each step reads, in the member's workspace.
pub(crate) async fn count_records(
    connection: &mut PgConnection,
    member: &Member,
    window: Option<DueSoonWindow>,
) -> Result<Counted, AppError> {
    let workspace = member.workspace_id.as_str();
    // The custom packs are counted in the statement that lists the active ones, so the active
    // packs never outnumber the packs the workspace can activate.
    let active = sqlx::query_as::<_, ActivePackRow>(sqlx::AssertSqlSafe(format!(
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
                         AND m.unmapped_at IS NULL
                   )) AS mapped,
                (SELECT count(*) FROM framework_packs custom
                 WHERE custom.workspace_id = $1 AND custom.origin = 'custom') AS custom_packs
         FROM framework_packs p
         JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON latest.active
         WHERE p.workspace_id = $1
         ORDER BY p.id"
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let custom = match active.first() {
        Some(row) => row.custom_packs,
        // With no pack active, none is counted done, so the total may come from a later read.
        None => sqlx::query_scalar(
            "SELECT count(*) FROM framework_packs WHERE workspace_id = $1 AND origin = 'custom'",
        )
        .bind(workspace)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?,
    };
    let mut judged_rows = Vec::with_capacity(active.len());
    for row in active {
        let pack = row.pack;
        let counts = readiness::policies_and_documents(
            connection,
            member,
            pack.origin,
            &pack.framework,
            &pack.edition,
            window,
        )
        .await?;
        judged_rows.push((pack, counts));
    }
    let (active_packs, packs) = judge_packs(judged_rows);
    let scope_kinds: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT entry.kind) FROM program_scope_entries entry
         WHERE entry.workspace_id = $1 AND program_scope_entry_active(entry.workspace_id, entry.id)",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let ControlCounts {
        owned,
        controls,
        in_statement,
        scheduled,
        applicable,
    } = sqlx::query_as::<_, ControlCounts>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM workspace_members owner
                    WHERE owner.workspace_id = $1
                      AND owner.member_id = control.definition->>'ownerMemberId'
                      AND {owners}
                )) AS owned,
                count(*) AS controls,
                count(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM applicability_statement_entries entry
                    WHERE (entry.workspace_id, entry.control_id) = ($1, control.id)
                      AND entry.statement_id = (
                          SELECT max(statement.id) FROM program_applicability_statements statement
                          WHERE statement.workspace_id = $1
                      )
                )) AS in_statement,
                count(*) FILTER (WHERE control.definition->>'applicability' = 'applicable'
                                   AND {due_on} IS NOT NULL) AS scheduled,
                count(*) FILTER (WHERE control.definition->>'applicability' = 'applicable')
                    AS applicable
         FROM ({controls}) control",
        owners = CONTROL_OWNERS.member_sql("owner"),
        due_on = review_due_on("$1", "control.id", "control.definition"),
        controls = current_control_definitions(),
    )))
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (acknowledged, assigned) = pair(
        connection,
        "WITH in_force AS (
             SELECT lifecycle.policy_id, lifecycle.revision
             FROM program_policy_revision_lifecycle lifecycle
             WHERE lifecycle.workspace_id = $1
               AND lifecycle.state = 'in_force'
         ),
         open_rounds AS (
             SELECT DISTINCT ON (a.policy_id)
                    a.round_id, a.policy_id, a.active_revision AS revision
             FROM policy_distribution_active_rounds a
             WHERE a.workspace_id = $1
             ORDER BY a.policy_id, a.round_number DESC
         ),
         round_counts AS (
             SELECT count(rec.id) FILTER (
                        WHERE rec.closed_state IS NULL AND rec.acknowledged_at IS NOT NULL
                    )::bigint AS acknowledged,
                    count(rec.id) FILTER (WHERE rec.closed_state IS NULL)::bigint AS assigned
             FROM open_rounds o
             JOIN policy_distribution_recipients rec
               ON (rec.workspace_id, rec.round_id) = ($1, o.round_id)
         ),
         legacy_counts AS (
             SELECT count(ack.assignment_id)::bigint AS acknowledged,
                    count(*)::bigint AS assigned
             FROM policy_acknowledgement_grants live
             JOIN in_force f ON (f.policy_id, f.revision) = (live.policy_id, live.revision)
             LEFT JOIN policy_acknowledgements ack
               ON (ack.workspace_id, ack.assignment_id) = (live.workspace_id, live.assignment_id)
             WHERE live.workspace_id = $1
               AND live.round_id IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM open_rounds o
                   WHERE o.policy_id = live.policy_id
               )
         )
         SELECT (SELECT acknowledged FROM round_counts) + (SELECT acknowledged FROM legacy_counts),
                (SELECT assigned FROM round_counts) + (SELECT assigned FROM legacy_counts)",
        workspace,
    )
    .await?;
    let (trainings_completed, trainings_assigned) = pair(
        connection,
        "SELECT count(*) FILTER (WHERE status.state = 'complete'), count(*)
         FROM training_person_status status
         WHERE status.workspace_id = $1 AND status.state <> 'excluded'",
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
         WHERE risk.workspace_id = $1 AND risk.closed_at IS NULL",
        workspace,
    )
    .await?;
    let (approved_risks, accepted_risks) = pair(
        connection,
        &format!(
            "SELECT count(*) FILTER (WHERE EXISTS (
                        SELECT 1 FROM program_risk_acceptances acceptance
                        JOIN program_risk_acceptance_decisions decision
                          ON (decision.workspace_id, decision.risk_id, decision.acceptance_id)
                             = (acceptance.workspace_id, acceptance.risk_id, acceptance.id)
                        WHERE (acceptance.workspace_id, acceptance.risk_id, acceptance.risk_revision)
                              = (risk.workspace_id, risk.id, latest.revision)
                          AND acceptance.withdrawn_at IS NULL
                          AND decision.decision = 'approved'
                          AND NOT {past_review}
                    )),
                    count(*)
             FROM program_risks risk
             CROSS JOIN LATERAL (
                 SELECT snapshot.revision, snapshot.treatment_strategy
                 FROM program_risk_snapshots snapshot
                 WHERE (snapshot.workspace_id, snapshot.risk_id) = (risk.workspace_id, risk.id)
                 ORDER BY snapshot.revision DESC LIMIT 1
             ) latest
             WHERE risk.workspace_id = $1 AND risk.closed_at IS NULL
               AND latest.treatment_strategy = 'accept'",
            past_review = date_overdue("acceptance.review_on"),
        ),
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
    let responsibilities_held = responsibilities::holders(&mut *connection, workspace)
        .await?
        .len() as i64;
    Ok(Counted {
        available_packs: catalogue::all()
            .iter()
            .map(|pack| families::framework_key(Origin::Shipped, pack.framework(), pack.edition()))
            .collect::<BTreeSet<_>>()
            .len() as i64
            + custom,
        active_packs,
        packs,
        scope_kinds,
        controls,
        in_statement,
        owned,
        responsibilities_held,
        applicable,
        scheduled,
        assigned,
        acknowledged,
        trainings_assigned,
        trainings_completed,
        vendors,
        tiered,
        risks,
        assessed,
        accepted_risks,
        approved_risks,
        engagements,
        with_auditor,
        ..Counted::default()
    })
}

/// Whether the next setup step may still lead Home ([`SetupChecklist::leads_home`]). Both facts it
/// reads only ever happen once: a removed auditor keeps their row, and the first activation keeps
/// its date. A finished setup has had an auditor, so a step that reopens later never leads again.
async fn leads_home(connection: &mut PgConnection, workspace: &str) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (
                    SELECT 1 FROM audit_engagement_reviewers reviewer WHERE reviewer.workspace_id = $1
                )
                AND NOT EXISTS (
                    SELECT 1 FROM framework_pack_activations activation
                    WHERE activation.workspace_id = $1 AND activation.active
                      AND activation.recorded_at < statement_timestamp() - make_interval(days => $2)
                )",
    )
    .bind(workspace)
    .bind(SETUP_LEAD_DAYS)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/workspace/setup-checklist",
    operation_id = "readSetupChecklist",
    responses(
        (status = 200, description = "Each stage of a first audit with its steps, every step counted from the workspace's records: done out of total, for the workspace or for each active framework, and whether it is done, to do or asks nothing of the workspace (not available)", body = SetupChecklist),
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
    jumpcloud: JumpcloudConfig,
    platforms: PlatformConfigs,
    headers: HeaderMap,
) -> Result<Json<SetupChecklist>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    crate::skip_query_compilation(&mut tx).await?;
    crate::reuse_query_plans(&mut tx).await?;
    let as_of: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let mut counted =
        count_records(&mut tx, &member, window.map(|Extension(window)| window)).await?;
    let connectors = connector_states(
        &state,
        &mut tx,
        &member,
        Configs {
            google_cloud,
            azure,
            aws,
            okta,
            google_workspace,
            entra,
            rippling,
            jumpcloud,
            platforms,
        },
    )
    .await?;
    (counted.connectors_working, counted.connectors) =
        working(connectors.into_iter().map(|(_, state)| state));
    let leads_home = leads_home(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let stages = stages(&counted);
    Ok(Json(SetupChecklist {
        access: member,
        as_of,
        complete: complete(&stages),
        leads_home,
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
                StepKey::TrainingCompleted
                | StepKey::RisksApproved
                | StepKey::AuditorRequestListReady => StepState::NotAvailable,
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
            active_packs: 1,
            packs: vec![judged()],
            scope_kinds: SCOPE_KINDS,
            controls: 62,
            in_statement: 62,
            owned: 62,
            responsibilities_held: RESPONSIBILITIES,
            applicable: 60,
            scheduled: 60,
            assigned: 4,
            acknowledged: 4,
            trainings_assigned: 0,
            trainings_completed: 0,
            connectors: 1,
            connectors_working: 1,
            vendors: 2,
            tiered: 2,
            risks: 3,
            assessed: 3,
            accepted_risks: 0,
            approved_risks: 0,
            engagements: 1,
            with_auditor: 1,
        };
        assert!(complete(&stages(&counted)));
        // An assigned training or an accepted risk holds it open until it is completed or approved.
        for (completed, approved, done) in [(0, 1, false), (2, 0, false), (2, 1, true)] {
            let used = Counted {
                trainings_assigned: 2,
                trainings_completed: completed,
                accepted_risks: 1,
                approved_risks: approved,
                packs: vec![judged()],
                ..counted
            };
            assert_eq!(complete(&stages(&used)), done);
        }
        // One acknowledgement still assigned holds it open again.
        let open = Counted {
            acknowledged: 3,
            packs: vec![judged()],
            ..counted
        };
        assert!(!complete(&stages(&open)));
    }

    fn soc2() -> ActivePack {
        ActivePack {
            origin: Origin::Shipped,
            framework: "aicpa-soc2-security".to_owned(),
            edition: "2017".to_owned(),
            name: "SOC 2".to_owned(),
            requirements: 33,
            mapped: 33,
        }
    }

    fn custom() -> ActivePack {
        ActivePack {
            origin: Origin::Custom,
            framework: "internal-ops".to_owned(),
            edition: "2026".to_owned(),
            name: "Internal operations".to_owned(),
            requirements: 4,
            mapped: 4,
        }
    }

    fn state_of(counted: &Counted, key: StepKey) -> StepState {
        states(counted)
            .into_iter()
            .find(|(step, _)| *step == key)
            .map(|(_, state)| state)
            .unwrap()
    }

    #[test]
    fn a_framework_step_with_nothing_to_count_is_to_do() {
        // SOC 2 activated before its starter controls are adopted: nothing is mapped, so no
        // evidence document is required yet, and that is not done.
        let before_adoption = Counted {
            available_packs: 12,
            active_packs: 1,
            packs: vec![JudgedPack {
                pack: ActivePack {
                    mapped: 0,
                    ..soc2()
                },
                policies: (0, 8),
                documents: (0, 0),
            }],
            ..Counted::default()
        };
        assert_eq!(
            state_of(&before_adoption, StepKey::FrameworksActive),
            StepState::Done
        );
        for key in [
            StepKey::RequirementsMapped,
            StepKey::PoliciesInForce,
            StepKey::EvidenceCollected,
        ] {
            assert_eq!(state_of(&before_adoption, key), StepState::ToDo, "{key:?}");
        }
        // Mapped controls that define no evidence item, and a custom pack with no required
        // policy and no policy linked to its controls, stay to do as well.
        let custom_pack = Counted {
            packs: vec![JudgedPack {
                pack: custom(),
                policies: (0, 0),
                documents: (0, 0),
            }],
            ..before_adoption
        };
        assert_eq!(
            state_of(&custom_pack, StepKey::RequirementsMapped),
            StepState::Done
        );
        assert_eq!(
            state_of(&custom_pack, StepKey::PoliciesInForce),
            StepState::ToDo
        );
        assert_eq!(
            state_of(&custom_pack, StepKey::EvidenceCollected),
            StepState::ToDo
        );
        // A pack whose requirements are all sections has nothing to map, and that is not done.
        let sections_only = Counted {
            packs: vec![JudgedPack {
                pack: ActivePack {
                    requirements: 0,
                    mapped: 0,
                    ..custom()
                },
                policies: (1, 1),
                documents: (1, 1),
            }],
            ..Counted::default()
        };
        assert_eq!(
            state_of(&sections_only, StepKey::RequirementsMapped),
            StepState::ToDo
        );
    }

    #[test]
    fn a_framework_step_is_done_only_when_every_active_framework_has_it_done() {
        let two = |custom_documents: (i64, i64)| Counted {
            active_packs: 2,
            packs: vec![
                JudgedPack {
                    pack: soc2(),
                    policies: (8, 8),
                    documents: (34, 34),
                },
                JudgedPack {
                    pack: custom(),
                    policies: (1, 1),
                    documents: custom_documents,
                },
            ],
            ..Counted::default()
        };
        let partly = two((1, 3));
        assert_eq!(
            state_of(&partly, StepKey::EvidenceCollected),
            StepState::ToDo
        );
        assert_eq!(state_of(&partly, StepKey::PoliciesInForce), StepState::Done);
        let evidence = stages(&partly)
            .into_iter()
            .flat_map(|stage| stage.steps)
            .find(|step| step.key == StepKey::EvidenceCollected)
            .unwrap();
        assert_eq!(evidence.counts.len(), 2);
        assert_eq!(
            state_of(&two((3, 3)), StepKey::EvidenceCollected),
            StepState::Done
        );
    }

    #[test]
    fn a_pack_whose_readiness_no_longer_reads_is_left_out() {
        assert!(judged(soc2(), None).is_none());
        let kept = judged(soc2(), Some(((0, 8), (0, 34)))).unwrap();
        assert_eq!((kept.policies, kept.documents), ((0, 8), (0, 34)));

        // When the sole active pack is deactivated mid-read, frameworks_active agrees with the
        // empty framework steps instead of counting the skipped pack as active.
        let (active_packs, packs) = judge_packs([(soc2(), None)]);
        assert_eq!(active_packs, 0);
        assert!(packs.is_empty());
        let counted = Counted {
            available_packs: 12,
            active_packs,
            packs,
            ..Counted::default()
        };
        assert_eq!(
            state_of(&counted, StepKey::FrameworksActive),
            StepState::ToDo
        );
        let frameworks = stages(&counted)
            .into_iter()
            .flat_map(|stage| stage.steps)
            .find(|step| step.key == StepKey::FrameworksActive)
            .unwrap();
        assert_eq!(
            (frameworks.counts[0].done, frameworks.counts[0].total),
            (0, 12)
        );

        // When one of two active packs is skipped, only the pack that still reads counts as active.
        let (active_packs, packs) =
            judge_packs([(soc2(), None), (custom(), Some(((1, 1), (1, 1))))]);
        assert_eq!(active_packs, 1);
        assert_eq!(packs.len(), 1);
    }

    #[test]
    fn connectors_count_set_up_ones_and_only_healthy_ones_work() {
        use ConnectorState::*;
        assert_eq!(working([NotSetUp, NotSetUp].into_iter()), (0, 0));
        assert_eq!(
            working([Healthy, Degraded, Failing, NeverRun, NotSetUp].into_iter()),
            (1, 4)
        );
    }

    #[test]
    fn reviews_are_scheduled_only_when_every_applicable_control_has_a_date() {
        let counted = |scheduled, applicable| Counted {
            scheduled,
            applicable,
            ..Counted::default()
        };
        assert_eq!(
            state_of(&counted(0, 0), StepKey::ReviewsScheduled),
            StepState::ToDo
        );
        assert_eq!(
            state_of(&counted(4, 5), StepKey::ReviewsScheduled),
            StepState::ToDo
        );
        assert_eq!(
            state_of(&counted(5, 5), StepKey::ReviewsScheduled),
            StepState::Done
        );
    }
}
