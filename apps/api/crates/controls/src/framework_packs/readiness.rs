//! How ready an active framework is: one figure, requirements met out of those that apply, with
//! its parts (controls with current evidence, checks passing, policies in force, evidence
//! documents collected) and what each part is missing. Every surface that shows readiness reads
//! it from [`compute`], so the framework list, the framework page, Home and an audit engagement
//! show the same number.
//!
//! The rule, judged on the server's UTC date:
//! - A requirement is **met** when it has at least one applicable mapped control, every
//!   applicable mapped control has current evidence under the evidence-freshness rule, no check
//!   pinned to those controls' current revisions failed or lacked evidence, and every policy
//!   linked to them has a revision in force.
//! - It **needs attention** when nothing else holds it back but evidence that is due soon or
//!   stale. It is not counted as met.
//! - It is **not met** when no control is mapped, an applicable mapped control has never had
//!   evidence, a pinned check failed or lacked evidence, or a linked policy is not in force.
//! - It is **not applicable** when every control mapped to it is excluded, as the Statement of
//!   Applicability records it. It leaves the denominator.
//!
//! The percentage is the met requirements out of those that apply, rounded down, so 100 means
//! every one of them is met. It is never shown without its count.

use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{Origin, PackPath, REQUIREMENT_IS_SECTION, active_pack, packs};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, TODAY_UTC,
        evidence_items::{
            EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus, item_state,
        },
        evidence_schedule::{Freshness, FreshnessState, freshness_join},
        not_found,
        policies::links::{self as policy_links, PolicyStanding},
    },
    people::{PersonRef, person_json},
};

/// Where a requirement stands under the readiness rule.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequirementReadiness {
    /// Every applicable mapped control has current evidence, its pinned checks pass and its
    /// linked policies are in force.
    Met,
    /// Only evidence that is due soon or stale holds it back. Not counted as met.
    NeedsAttention,
    /// No control, evidence never provided, a pinned check failed or lacked evidence, or a
    /// linked policy is not in force.
    NotMet,
    /// Every mapped control is excluded. Left out of the figure.
    NotApplicable,
}

/// The one readiness figure of a framework: requirements met out of those that apply.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessFigure {
    /// Requirements met.
    pub met: i64,
    /// Requirements that apply: every requirement except sections and those not applicable.
    pub applicable: i64,
    /// `met` out of `applicable` as a whole percentage, rounded down; absent when none applies.
    #[schema(required = true)]
    pub percent: Option<i64>,
    pub needs_attention: i64,
    pub not_met: i64,
    /// Requirements left out of `applicable` because every control mapped to them is excluded.
    pub not_applicable: i64,
}

/// A mapped control's evidence today: its freshness and its pinned checks' outcomes.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlEvidence {
    freshness: Freshness,
    /// Checks pinned to the control's current revision, each once, by its worst saved outcome.
    checks: CheckCounts,
}

#[derive(Clone, Copy, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckCounts {
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
}

/// A pinned check's outcome on one control revision: failed when any saved receipt failed, then
/// insufficient evidence, then passed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PinnedOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PinnedCheck {
    check_id: String,
    title: String,
    result: PinnedOutcome,
    checked_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ControlRow {
    id: i64,
    title: String,
    #[sqlx(json(nullable))]
    owner: Option<PersonRef>,
    excluded: bool,
    freshness: DbJson<Freshness>,
    checks: DbJson<Vec<PinnedCheck>>,
}

#[derive(FromRow)]
struct ItemRow {
    control_id: i64,
    id: String,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
}

/// A control in a missing list, by title.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlName {
    control_id: String,
    title: String,
}

/// An applicable control without current evidence.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlGap {
    control_id: String,
    title: String,
    #[schema(required = true)]
    owner: Option<PersonRef>,
    freshness: Freshness,
    /// Identifiers of the requirements the control is mapped to, in pack order.
    requirements: Vec<String>,
}

/// A check pinned to an applicable control that failed or lacked evidence.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckGap {
    control_id: String,
    control_title: String,
    check_id: String,
    title: String,
    result: PinnedOutcome,
    checked_at: DateTime<Utc>,
    requirements: Vec<String>,
}

/// A policy linked to an applicable control with no revision in force.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyGap {
    policy: PolicyStanding,
    controls: Vec<ControlName>,
    requirements: Vec<String>,
}

/// A required evidence item of an applicable control with no current document.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentGap {
    control_id: String,
    control_title: String,
    item_id: String,
    name: String,
    /// `missing` or `stale`.
    state: EvidenceItemState,
    requirements: Vec<String>,
}

/// A requirement that applies and is not met.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequirementGap {
    identifier: String,
    title: String,
    state: RequirementReadiness,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlPart {
    /// Applicable mapped controls whose evidence is current.
    met: i64,
    /// Applicable controls mapped to the framework's requirements.
    total: i64,
    missing: Vec<ControlGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckPart {
    /// Pinned checks that passed.
    met: i64,
    /// Checks pinned to applicable mapped controls' current revisions, each once per control,
    /// without those that were not applicable.
    total: i64,
    missing: Vec<CheckGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyPart {
    /// Linked policies with a revision in force.
    met: i64,
    /// Policies currently linked to applicable mapped controls, each once.
    total: i64,
    missing: Vec<PolicyGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentPart {
    /// Required evidence items with a current document.
    met: i64,
    /// Required, active evidence items of applicable mapped controls.
    total: i64,
    missing: Vec<DocumentGap>,
}

/// An active framework's readiness: the figure, its parts and what each is missing.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkReadiness {
    /// When the server judged it; freshness is judged on this date in UTC.
    as_of: DateTime<Utc>,
    figure: ReadinessFigure,
    controls: ControlPart,
    checks: CheckPart,
    policies: PolicyPart,
    evidence_documents: DocumentPart,
    /// Requirements that apply and are not met, in pack order.
    requirements: Vec<RequirementGap>,
}

impl FrameworkReadiness {
    /// The headline figure, as the framework list and Home show it.
    pub fn figure(&self) -> &ReadinessFigure {
        &self.figure
    }
}

/// Everything [`compute`] judged: the report, and each requirement's and control's standing for
/// the requirement view.
pub(crate) struct Judged {
    pub(crate) report: FrameworkReadiness,
    /// By requirement row ID; sections have none.
    pub(crate) requirements: HashMap<i64, RequirementReadiness>,
    /// By control ID: owner and evidence of every mapped control.
    pub(crate) controls: HashMap<i64, (Option<PersonRef>, ControlEvidence)>,
}

/// Judges the readiness of pack `pack` (its row ID) in the member's workspace.
pub(crate) async fn compute(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
) -> Result<Judged, ApiFailure> {
    let workspace = &member.workspace_id;
    let (as_of, today): (DateTime<Utc>, NaiveDate) =
        sqlx::query_as(&format!("SELECT statement_timestamp(), {TODAY_UTC}"))
            .fetch_one(&mut *connection)
            .await
            .map_err(access::unavailable)?;
    let requirements = sqlx::query_as::<_, (i64, String, String, bool)>(&format!(
        "SELECT r.id, r.identifier, r.title, {REQUIREMENT_IS_SECTION}
         FROM framework_pack_requirements r WHERE r.workspace_id = $1 AND r.pack_id = $2
         ORDER BY r.position"
    ))
    .bind(workspace)
    .bind(pack)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mappings = sqlx::query_as::<_, (i64, i64)>(
        "SELECT m.requirement_id, m.control_id FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND r.pack_id = $2 ORDER BY m.id",
    )
    .bind(workspace)
    .bind(pack)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let mapped: Vec<i64> = mappings
        .iter()
        .map(|(_, control)| *control)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let controls = sqlx::query_as::<_, ControlRow>(&format!(
        "SELECT c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                {owner} AS owner,
                COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded,
                jsonb_build_object('state', freshness.freshness, 'date', freshness.freshness_on) AS freshness,
                COALESCE((
                    SELECT jsonb_agg(jsonb_build_object('checkId', pinned.check_id, 'title', pinned.title,
                                                        'result', pinned.result, 'checkedAt', pinned.checked_at)
                                     ORDER BY pinned.check_id)
                    FROM (
                        SELECT link.check_id,
                               (array_agg(link.check_title ORDER BY link.checked_at DESC))[1] AS title,
                               CASE WHEN bool_or(link.result = 'failed') THEN 'failed'
                                    WHEN bool_or(link.result = 'insufficient_evidence') THEN 'insufficient_evidence'
                                    WHEN bool_or(link.result = 'passed') THEN 'passed'
                                    ELSE 'not_applicable' END AS result,
                               max(link.checked_at) AS checked_at
                        FROM control_evidence_links link
                        WHERE (link.workspace_id, link.control_id, link.control_revision)
                            = (c.workspace_id, c.id, COALESCE(latest.revision, 1))
                        GROUP BY link.check_id
                    ) pinned
                ), '[]'::jsonb) AS checks
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         {freshness}
         WHERE c.workspace_id = $1 AND c.id = ANY($2)",
        owner = person_json(
            "c.workspace_id",
            "COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id)"
        ),
        freshness = freshness_join(
            "c.workspace_id",
            "c.id",
            "COALESCE(latest.revision, 1)",
            &format!("COALESCE(latest.definition, {ORIGINAL_DEFINITION})"),
        ),
    ))
    .bind(workspace)
    .bind(&mapped)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    let applicable: Vec<i64> = controls
        .iter()
        .filter(|control| !control.excluded)
        .map(|control| control.id)
        .collect();
    let policies = policy_links::for_controls(connection, member, &applicable).await?;
    let items = sqlx::query_as::<_, ItemRow>(
        "SELECT i.control_id, i.id::text AS id, latest.definition,
                (SELECT max(p.evidence_on) FROM control_evidence_item_documents l
                 JOIN control_document_pins p ON (p.workspace_id, p.id) = (l.workspace_id, l.pin_id)
                 WHERE (l.workspace_id, l.item_id) = (i.workspace_id, i.id)) AS latest_on
         FROM control_evidence_items i
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE i.workspace_id = $1 AND i.control_id = ANY($2)
           AND latest.status = 'active' AND latest.definition->>'need' = 'required'
         ORDER BY i.control_id, i.id",
    )
    .bind(workspace)
    .bind(&applicable)
    .fetch_all(&mut *connection)
    .await
    .map_err(access::unavailable)?;
    Ok(judge(
        as_of,
        today,
        &requirements,
        &mappings,
        controls,
        &policies,
        items,
    ))
}

/// Applies the rule to what [`compute`] read. Kept apart from the reads so the rule can be
/// tested without a database.
fn judge(
    as_of: DateTime<Utc>,
    today: NaiveDate,
    requirements: &[(i64, String, String, bool)],
    mappings: &[(i64, i64)],
    controls: Vec<ControlRow>,
    policies: &HashMap<i64, Vec<PolicyStanding>>,
    items: Vec<ItemRow>,
) -> Judged {
    let controls: HashMap<i64, ControlRow> = controls
        .into_iter()
        .map(|control| (control.id, control))
        .collect();
    let mut by_requirement: HashMap<i64, Vec<i64>> = HashMap::new();
    for (requirement, control) in mappings {
        by_requirement
            .entry(*requirement)
            .or_default()
            .push(*control);
    }
    let checks_hold = |control: &ControlRow| {
        control.checks.0.iter().any(|check| {
            matches!(
                check.result,
                PinnedOutcome::Failed | PinnedOutcome::InsufficientEvidence
            )
        })
    };
    let policies_hold = |control: i64| {
        policies
            .get(&control)
            .is_some_and(|linked| linked.iter().any(|policy| !policy.in_force()))
    };

    let mut states = HashMap::new();
    let mut figure = ReadinessFigure {
        met: 0,
        applicable: 0,
        percent: None,
        needs_attention: 0,
        not_met: 0,
        not_applicable: 0,
    };
    let mut gaps = Vec::new();
    // Identifiers of the requirements each control is mapped to, in pack order.
    let mut cited: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, identifier, title, section) in requirements {
        if *section {
            continue;
        }
        let mapped = by_requirement.get(id).map(Vec::as_slice).unwrap_or(&[]);
        for control in mapped {
            cited.entry(*control).or_default().push(identifier.clone());
        }
        let applicable: Vec<&ControlRow> = mapped
            .iter()
            .filter_map(|control| controls.get(control))
            .filter(|control| !control.excluded)
            .collect();
        let state = if mapped.is_empty() {
            RequirementReadiness::NotMet
        } else if applicable.is_empty() {
            RequirementReadiness::NotApplicable
        } else if applicable.iter().copied().any(|control| {
            matches!(control.freshness.0.state, FreshnessState::NeverProvided)
                || checks_hold(control)
                || policies_hold(control.id)
        }) {
            RequirementReadiness::NotMet
        } else if applicable.iter().copied().any(|control| {
            matches!(
                control.freshness.0.state,
                FreshnessState::DueSoon | FreshnessState::Stale
            )
        }) {
            RequirementReadiness::NeedsAttention
        } else {
            RequirementReadiness::Met
        };
        match state {
            RequirementReadiness::Met => figure.met += 1,
            RequirementReadiness::NeedsAttention => figure.needs_attention += 1,
            RequirementReadiness::NotMet => figure.not_met += 1,
            RequirementReadiness::NotApplicable => figure.not_applicable += 1,
        }
        if matches!(
            state,
            RequirementReadiness::NeedsAttention | RequirementReadiness::NotMet
        ) {
            gaps.push(RequirementGap {
                identifier: identifier.clone(),
                title: title.clone(),
                state,
            });
        }
        states.insert(*id, state);
    }
    figure.applicable = figure.met + figure.needs_attention + figure.not_met;
    figure.percent = (figure.applicable > 0).then(|| figure.met * 100 / figure.applicable);

    let cites = |control: i64| cited.get(&control).cloned().unwrap_or_default();
    let mut applicable: Vec<&ControlRow> = controls
        .values()
        .filter(|control| !control.excluded)
        .collect();
    applicable.sort_by(|a, b| a.title.cmp(&b.title).then(a.id.cmp(&b.id)));

    let mut control_part = ControlPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    let mut check_part = CheckPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for control in applicable.iter().copied() {
        control_part.total += 1;
        if matches!(control.freshness.0.state, FreshnessState::Current) {
            control_part.met += 1;
        } else {
            control_part.missing.push(ControlGap {
                control_id: control.id.to_string(),
                title: control.title.clone(),
                owner: control.owner.clone(),
                freshness: control.freshness.0.clone(),
                requirements: cites(control.id),
            });
        }
        for check in &control.checks.0 {
            match check.result {
                PinnedOutcome::NotApplicable => continue,
                PinnedOutcome::Passed => check_part.met += 1,
                PinnedOutcome::Failed | PinnedOutcome::InsufficientEvidence => {
                    check_part.missing.push(CheckGap {
                        control_id: control.id.to_string(),
                        control_title: control.title.clone(),
                        check_id: check.check_id.clone(),
                        title: check.title.clone(),
                        result: check.result,
                        checked_at: check.checked_at,
                        requirements: cites(control.id),
                    });
                }
            }
            check_part.total += 1;
        }
    }

    // Each linked policy once, with the applicable controls it is linked to.
    let mut linked: Vec<(PolicyStanding, Vec<&ControlRow>)> = Vec::new();
    for control in applicable.iter().copied() {
        for policy in policies.get(&control.id).into_iter().flatten() {
            match linked
                .iter_mut()
                .find(|(known, _)| known.policy_id() == policy.policy_id())
            {
                Some((_, controls)) => controls.push(control),
                None => linked.push((policy.clone(), vec![control])),
            }
        }
    }
    linked.sort_by(|(a, _), (b, _)| a.title().cmp(b.title()));
    let mut policy_part = PolicyPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for (policy, linked_controls) in linked {
        policy_part.total += 1;
        if policy.in_force() {
            policy_part.met += 1;
            continue;
        }
        let mut requirements: Vec<String> = Vec::new();
        for control in linked_controls.iter().copied() {
            for identifier in cites(control.id) {
                if !requirements.contains(&identifier) {
                    requirements.push(identifier);
                }
            }
        }
        policy_part.missing.push(PolicyGap {
            policy,
            controls: linked_controls
                .iter()
                .map(|control| ControlName {
                    control_id: control.id.to_string(),
                    title: control.title.clone(),
                })
                .collect(),
            requirements,
        });
    }

    let mut document_part = DocumentPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    let mut items: Vec<(&ControlRow, ItemRow)> = items
        .into_iter()
        .filter_map(|item| Some((controls.get(&item.control_id)?, item)))
        .collect();
    items.sort_by(|(a, x), (b, y)| {
        a.title
            .cmp(&b.title)
            .then(a.id.cmp(&b.id))
            .then(x.definition.0.name.cmp(&y.definition.0.name))
    });
    for (control, item) in items {
        document_part.total += 1;
        let (state, _) = item_state(
            &item.definition.0,
            EvidenceItemStatus::Active,
            item.latest_on,
            today,
            None,
        );
        if matches!(
            state,
            EvidenceItemState::Current | EvidenceItemState::DueSoon
        ) {
            document_part.met += 1;
            continue;
        }
        document_part.missing.push(DocumentGap {
            control_id: control.id.to_string(),
            control_title: control.title.clone(),
            item_id: item.id,
            name: item.definition.0.name.clone(),
            state,
            requirements: cites(control.id),
        });
    }

    let judged_controls = controls
        .into_iter()
        .map(|(id, control)| {
            let mut counts = CheckCounts::default();
            for check in &control.checks.0 {
                match check.result {
                    PinnedOutcome::Passed => counts.passed += 1,
                    PinnedOutcome::Failed => counts.failed += 1,
                    PinnedOutcome::InsufficientEvidence => counts.insufficient_evidence += 1,
                    PinnedOutcome::NotApplicable => {}
                }
            }
            (
                id,
                (
                    control.owner,
                    ControlEvidence {
                        freshness: control.freshness.0,
                        checks: counts,
                    },
                ),
            )
        })
        .collect();
    Judged {
        report: FrameworkReadiness {
            as_of,
            figure,
            controls: control_part,
            checks: check_part,
            policies: policy_part,
            evidence_documents: document_part,
            requirements: gaps,
        },
        requirements: states,
        controls: judged_controls,
    }
}

/// Today's readiness of an active framework in the member's workspace, the figure every surface
/// shows. `None` when the workspace has not recorded the pack or it is not active. An audit
/// engagement reads its framework's figure through this.
pub async fn of_pack(
    connection: &mut PgConnection,
    member: &Member,
    origin: Origin,
    framework: &str,
    edition: &str,
) -> Result<Option<FrameworkReadiness>, ApiFailure> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    match super::recorded_pack(connection, member, &path, false).await? {
        Some(pack) if pack.active => Ok(Some(compute(connection, member, pack.id).await?.report)),
        _ => Ok(None),
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessView {
    access: Member,
    pack: packs::PackSummary,
    readiness: FrameworkReadiness,
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/readiness",
    operation_id = "readFrameworkReadiness",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    responses(
        (status = 200, description = "Requirements met out of those that apply, with controls with current evidence, checks passing, policies in force and evidence documents collected, each with what it is missing", body = ReadinessView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "Readiness could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
) -> Result<Json<ReadinessView>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let pack = active_pack(&mut tx, &member, &path, false).await?;
    let readiness = compute(&mut tx, &member, pack.id).await?.report;
    let pack = packs::bare_summary(&mut tx, &member, &path)
        .await?
        .with_readiness(Some(readiness.figure().clone()));
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ReadinessView {
        access: member,
        pack,
        readiness,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch() -> DateTime<Utc> {
        DateTime::from_timestamp(0, 0).unwrap()
    }

    fn freshness(state: FreshnessState) -> DbJson<Freshness> {
        DbJson(Freshness { state, date: None })
    }

    fn control(
        id: i64,
        state: FreshnessState,
        excluded: bool,
        checks: &[PinnedOutcome],
    ) -> ControlRow {
        ControlRow {
            id,
            title: format!("Control {id}"),
            owner: None,
            excluded,
            freshness: freshness(state),
            checks: DbJson(
                checks
                    .iter()
                    .enumerate()
                    .map(|(index, result)| PinnedCheck {
                        check_id: format!("check-{id}-{index}"),
                        title: format!("Check {index}"),
                        result: *result,
                        checked_at: epoch(),
                    })
                    .collect(),
            ),
        }
    }

    fn requirement(id: i64) -> (i64, String, String, bool) {
        (id, format!("R{id}"), format!("Requirement {id}"), false)
    }

    #[test]
    fn each_state_follows_the_rule_and_not_applicable_leaves_the_denominator() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let requirements = vec![
            (0, "S".to_owned(), "Section".to_owned(), true),
            requirement(1),
            requirement(2),
            requirement(3),
            requirement(4),
            requirement(5),
            requirement(6),
            requirement(7),
        ];
        // 1 met; 2 due soon; 3 never provided; 4 failed check; 5 every control excluded;
        // 6 no control; 7 one excluded and one current control.
        let mappings = vec![
            (1, 10),
            (2, 20),
            (3, 30),
            (4, 40),
            (5, 50),
            (7, 50),
            (7, 10),
        ];
        let controls = vec![
            control(10, FreshnessState::Current, false, &[PinnedOutcome::Passed]),
            control(20, FreshnessState::DueSoon, false, &[]),
            control(30, FreshnessState::NeverProvided, false, &[]),
            control(
                40,
                FreshnessState::Current,
                false,
                &[PinnedOutcome::Failed, PinnedOutcome::NotApplicable],
            ),
            control(50, FreshnessState::NeverProvided, true, &[]),
        ];
        let judged = judge(
            epoch(),
            today,
            &requirements,
            &mappings,
            controls,
            &HashMap::new(),
            Vec::new(),
        );
        let state = |id: i64| judged.requirements[&id];
        assert_eq!(state(1), RequirementReadiness::Met);
        assert_eq!(state(2), RequirementReadiness::NeedsAttention);
        assert_eq!(state(3), RequirementReadiness::NotMet);
        assert_eq!(state(4), RequirementReadiness::NotMet);
        assert_eq!(state(5), RequirementReadiness::NotApplicable);
        assert_eq!(state(6), RequirementReadiness::NotMet);
        assert_eq!(state(7), RequirementReadiness::Met);
        assert!(!judged.requirements.contains_key(&0));
        assert_eq!(
            judged.report.figure,
            ReadinessFigure {
                met: 2,
                applicable: 6,
                percent: Some(33),
                needs_attention: 1,
                not_met: 3,
                not_applicable: 1,
            }
        );
        let report = &judged.report;
        assert_eq!((report.controls.met, report.controls.total), (2, 4));
        let missing: Vec<&str> = report
            .controls
            .missing
            .iter()
            .map(|gap| gap.control_id.as_str())
            .collect();
        assert_eq!(missing, ["20", "30"]);
        assert_eq!((report.checks.met, report.checks.total), (1, 2));
        assert_eq!(report.checks.missing.len(), 1);
        assert_eq!(report.checks.missing[0].requirements, ["R4"]);
        let unmet: Vec<&str> = report
            .requirements
            .iter()
            .map(|gap| gap.identifier.as_str())
            .collect();
        assert_eq!(unmet, ["R2", "R3", "R4", "R6"]);
    }

    #[test]
    fn a_policy_not_in_force_holds_a_requirement_back_and_documents_are_a_part() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let requirements: Vec<_> = (1..=2).map(requirement).collect();
        let mappings = vec![(1, 10), (2, 20)];
        let policies = HashMap::from([
            (
                10,
                vec![
                    policy_links::example_standing("1", "Access policy", true),
                    policy_links::example_standing("2", "Change policy", false),
                ],
            ),
            (
                20,
                vec![policy_links::example_standing("1", "Access policy", true)],
            ),
        ]);
        let item = |control: i64, id: &str, latest_on: Option<NaiveDate>| ItemRow {
            control_id: control,
            id: id.to_owned(),
            definition: DbJson(
                serde_json::from_value(serde_json::json!({
                    "name": format!("Item {id}"), "description": "Synthetic item.",
                    "type": "recurring", "cadence": "periodic", "interval": "monthly",
                    "providingRole": "Engineering", "need": "required"
                }))
                .unwrap(),
            ),
            latest_on,
        };
        let judged = judge(
            epoch(),
            today,
            &requirements,
            &mappings,
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(20, FreshnessState::Current, false, &[]),
            ],
            &policies,
            vec![
                item(10, "1", NaiveDate::from_ymd_opt(2026, 12, 1)),
                item(10, "2", NaiveDate::from_ymd_opt(2026, 9, 1)),
                item(20, "3", None),
            ],
        );
        assert_eq!(judged.requirements[&1], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&2], RequirementReadiness::Met);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (1, 2));
        assert_eq!(report.policies.missing.len(), 1);
        assert_eq!(report.policies.missing[0].policy.policy_id(), "2");
        assert_eq!(report.policies.missing[0].requirements, ["R1"]);
        assert_eq!(
            (
                report.evidence_documents.met,
                report.evidence_documents.total
            ),
            (1, 3)
        );
        let missing: Vec<(&str, EvidenceItemState)> = report
            .evidence_documents
            .missing
            .iter()
            .map(|gap| (gap.item_id.as_str(), gap.state))
            .collect();
        assert_eq!(
            missing,
            [
                ("2", EvidenceItemState::Stale),
                ("3", EvidenceItemState::Missing)
            ]
        );
    }

    #[test]
    fn a_percentage_is_rounded_down_and_absent_when_nothing_applies() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 6).unwrap();
        let requirements: Vec<_> = (1..=3).map(requirement).collect();
        let mappings = vec![(1, 10), (2, 10), (3, 30)];
        let judged = judge(
            epoch(),
            today,
            &requirements,
            &mappings,
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(30, FreshnessState::Stale, false, &[]),
            ],
            &HashMap::new(),
            Vec::new(),
        );
        assert_eq!(judged.report.figure.percent, Some(66));
        let judged = judge(
            epoch(),
            today,
            &requirements[..1],
            &[(1, 50)],
            vec![control(50, FreshnessState::Current, true, &[])],
            &HashMap::new(),
            Vec::new(),
        );
        assert_eq!(judged.report.figure.percent, None);
        assert_eq!(judged.report.figure.not_applicable, 1);
    }
}
