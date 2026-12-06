//! How ready an active framework is: one figure, requirements met out of those that apply, with
//! its parts (controls with current evidence, checks passing, policies in force, evidence
//! documents collected) and what each part is missing. Every surface that shows readiness reads
//! it from [`compute`], so the framework list, the framework page, Home and an audit engagement
//! show the same number.
//!
//! The rule, judged on the server's UTC date:
//! - A requirement is **met** when it has at least one applicable mapped control, every
//!   applicable mapped control has current evidence, no check pinned to those controls' current
//!   revisions failed or lacked evidence, and every policy it needs is in force.
//! - A control has current evidence when the evidence-freshness rule says current or due soon
//!   and none of its active required evidence documents is missing or stale.
//! - The policies it needs are the framework's required policies that list it, each judged by
//!   the policies linked to the starter control that carries it (as the Policies screen judges
//!   them; a `required_when_applicable` one drops out while that control is excluded), and every
//!   policy linked to any other applicable mapped control.
//! - It is **due soon** when it is met and some of that evidence, or a required document, is due
//!   soon. It counts as met and is also counted on its own.
//! - It is **not met** otherwise: no control is mapped, a control has never had evidence or only
//!   stale evidence, a required document is missing or stale, a pinned check failed or lacked
//!   evidence, or a policy it needs is not in force.
//! - It is **not applicable** when every control mapped to it is excluded, as the Statement of
//!   Applicability records it. It leaves the denominator.
//!
//! The percentage is the met requirements out of those that apply, rounded down, so 100 means
//! every one of them is met. It is never shown without its count.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::PathRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, active_pack,
    catalogue::{self, PolicyNeed},
    packs,
};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    checks::{CheckStatus, SelfReportedSource, self_reported_json},
    config::DueSoonWindow,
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
    /// Every applicable mapped control has current evidence, its pinned checks pass and every
    /// policy it needs is in force.
    Met,
    /// Met, with evidence or a required document due soon. Counted as met.
    DueSoon,
    /// No control, evidence never provided or stale, a required document missing or stale, a
    /// pinned check failed or lacked evidence, or a policy it needs is not in force.
    NotMet,
    /// Every mapped control is excluded. Left out of the figure.
    NotApplicable,
}

/// The one readiness figure of a framework: requirements met out of those that apply.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessFigure {
    /// Requirements met, those due soon included.
    pub met: i64,
    /// Requirements that apply: every requirement except sections and those not applicable.
    pub applicable: i64,
    /// `met` out of `applicable` as a whole percentage, rounded down; absent when none applies.
    #[schema(required = true)]
    pub percent: Option<i64>,
    /// Met requirements whose evidence or a required document is due soon; part of `met`.
    pub due_soon: i64,
    pub not_met: i64,
    /// Requirements left out of `applicable` because every control mapped to them is excluded.
    pub not_applicable: i64,
}

/// A mapped control's evidence today: its freshness, its pinned checks' outcomes and its
/// required documents not collected.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlEvidence {
    freshness: Freshness,
    /// Checks pinned to the control's current revision, each once, by its worst saved outcome.
    checks: CheckCounts,
    /// Active required evidence documents that are missing or stale.
    documents_not_collected: i64,
}

#[derive(Clone, Copy, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckCounts {
    passed: i64,
    failed: i64,
    insufficient_evidence: i64,
}

/// A pinned check on one control revision, by its worst saved outcome (failed, then
/// insufficient evidence, then passed), with the title and time of the newest receipt that has
/// that outcome.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PinnedCheck {
    check_id: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    /// The custom rule and token behind a check a script reported; absent for a connector's.
    self_reported: Option<SelfReportedSource>,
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

/// The adopted control that carries a required policy.
#[derive(Clone, FromRow)]
struct CarrierRow {
    library_entry_id: String,
    id: i64,
    title: String,
    excluded: bool,
}

/// A policy the framework requires, with the adopted control that carries it, if any.
struct RequiredRead {
    title: String,
    need: PolicyNeed,
    requirements: Vec<String>,
    carrier: Option<CarrierRow>,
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
    /// Active required evidence documents that are missing or stale.
    documents_not_collected: i64,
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
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    requirements: Vec<String>,
    /// Present when a script reported the check for a custom rule through an API token: the
    /// result is self-reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    self_reported: Option<SelfReportedSource>,
}

/// Why a policy the readiness counts is not in force.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyGapState {
    /// The starter control that carries the required policy is not adopted.
    ControlNotAdopted,
    /// No policy is linked to the control that carries the required policy.
    NoPolicyLinked,
    /// Linked, but no linked policy has a revision in force.
    NotInForce,
}

/// A policy the readiness counts that is not in force: one the framework requires, or one
/// linked to an applicable mapped control.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyGap {
    /// The framework's name for a required policy, or the linked policy's own title.
    title: String,
    /// True when the framework lists it among its required policies.
    required: bool,
    state: PolicyGapState,
    /// The linked policy the state comes from; absent when none is linked.
    #[schema(required = true)]
    policy: Option<PolicyStanding>,
    /// The control that carries a required policy, or the applicable controls a policy is
    /// linked to.
    controls: Vec<ControlName>,
    /// Requirements it holds back, in pack order.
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
    /// The date the newest linked document is evidence for; absent while none is linked.
    #[schema(required = true)]
    evidence_on: Option<NaiveDate>,
    /// When a periodic item was due again; absent for a missing or one-off item.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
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
    /// Applicable mapped controls whose evidence is current (due soon included).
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
    /// Counted policies in force.
    met: i64,
    /// The framework's required policies, and each policy linked to another applicable mapped
    /// control, each once.
    total: i64,
    missing: Vec<PolicyGap>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocumentPart {
    /// Required evidence items with a current document (due soon included).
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

    /// When the figure was judged. Evidence freshness is judged on this date in UTC, so a
    /// surface that shows the figure states it beside the figure.
    pub fn as_of(&self) -> DateTime<Utc> {
        self.as_of
    }

    /// The policies part as a count: policies in force out of those it counts.
    pub fn policies_in_force(&self) -> (i64, i64) {
        (self.policies.met, self.policies.total)
    }

    /// The evidence documents part as a count: required evidence items with a current document
    /// out of the required items of applicable mapped controls.
    pub fn documents_collected(&self) -> (i64, i64) {
        (self.evidence_documents.met, self.evidence_documents.total)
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

/// Judges the readiness of pack `pack` (its row ID, at `path`) in the member's workspace.
/// `window` is the deployment's due-soon window for evidence documents.
pub(crate) async fn compute(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
    path: &PackPath,
    window: Option<DueSoonWindow>,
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
    let controls = if mapped.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, ControlRow>(&format!(
            "SELECT c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                    {owner} AS owner,
                    COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded,
                    jsonb_build_object('state', freshness.freshness, 'date', freshness.freshness_on) AS freshness,
                    COALESCE((
                        SELECT jsonb_agg(jsonb_build_object('checkId', pinned.check_id, 'title', pinned.check_title,
                                                            'result', pinned.result, 'checkedAt', pinned.checked_at,
                                                            'selfReported', pinned.self_reported)
                                         ORDER BY pinned.check_id)
                        FROM (
                            SELECT DISTINCT ON (link.check_id)
                                   link.check_id, link.check_title, link.result::text AS result, link.checked_at,
                                   {self_reported} AS self_reported
                            FROM control_evidence_links link
                            WHERE (link.workspace_id, link.control_id, link.control_revision)
                                = (c.workspace_id, c.id, COALESCE(latest.revision, 1))
                            ORDER BY link.check_id,
                                     CASE link.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1
                                                      WHEN 'passed' THEN 2 ELSE 3 END,
                                     link.checked_at DESC, link.id DESC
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
            self_reported = self_reported_json("link.workspace_id", "link.check_id"),
        ))
        .bind(workspace)
        .bind(&mapped)
        .fetch_all(&mut *connection)
        .await
        .map_err(access::unavailable)?
    };
    let applicable: Vec<i64> = controls
        .iter()
        .filter(|control| !control.excluded)
        .map(|control| control.id)
        .collect();
    let listed = if path.origin == Origin::Shipped {
        catalogue::required_policies(&path.framework, &path.edition)
    } else {
        &[]
    };
    let entries: Vec<&str> = listed
        .iter()
        .map(|item| item.starter_control.as_str())
        .collect();
    let carriers = if entries.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, CarrierRow>(&format!(
            "SELECT entry.library_entry_id, c.id, COALESCE(latest.definition->>'title', c.title) AS title,
                    COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded
             FROM control_adoption_entries entry
             JOIN program_controls c ON (c.workspace_id, c.id) = (entry.workspace_id, entry.control_id)
             {LATEST_CONTROL_REVISION}
             WHERE entry.workspace_id = $1 AND entry.library_entry_id = ANY($2)
             ORDER BY c.id"
        ))
        .bind(workspace)
        .bind(&entries)
        .fetch_all(&mut *connection)
        .await
        .map_err(access::unavailable)?
    };
    let required: Vec<RequiredRead> = listed
        .iter()
        .map(|item| RequiredRead {
            title: item.title.clone(),
            need: item.need,
            requirements: item.requirements.clone(),
            carrier: carriers
                .iter()
                .find(|carrier| carrier.library_entry_id == item.starter_control)
                .cloned(),
        })
        .collect();
    let linked: Vec<i64> = applicable
        .iter()
        .copied()
        .chain(carriers.iter().map(|carrier| carrier.id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let policies = policy_links::for_controls(connection, member, &linked).await?;
    let items = if applicable.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as::<_, ItemRow>(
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
        .map_err(access::unavailable)?
    };
    Ok(judge(Reads {
        as_of,
        today,
        due_soon_days: window.map(DueSoonWindow::days),
        requirements,
        mappings,
        controls,
        policies,
        items,
        required,
    }))
}

/// What [`compute`] read, for [`judge`].
struct Reads {
    as_of: DateTime<Utc>,
    today: NaiveDate,
    due_soon_days: Option<u16>,
    requirements: Vec<(i64, String, String, bool)>,
    mappings: Vec<(i64, i64)>,
    controls: Vec<ControlRow>,
    /// By control ID: the policies linked to each applicable mapped control and each carrier.
    policies: HashMap<i64, Vec<PolicyStanding>>,
    items: Vec<ItemRow>,
    required: Vec<RequiredRead>,
}

/// A control's evidence under the rule.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Standing {
    Current,
    DueSoon,
    Lacking,
}

/// Applies the rule to what [`compute`] read. Kept apart from the reads so the rule can be
/// tested without a database.
fn judge(reads: Reads) -> Judged {
    let Reads {
        as_of,
        today,
        due_soon_days,
        requirements,
        mappings,
        controls,
        policies,
        items,
        required,
    } = reads;
    let controls: HashMap<i64, ControlRow> = controls
        .into_iter()
        .map(|control| (control.id, control))
        .collect();
    let mut by_requirement: HashMap<i64, Vec<i64>> = HashMap::new();
    for (requirement, control) in &mappings {
        by_requirement
            .entry(*requirement)
            .or_default()
            .push(*control);
    }
    let position: HashMap<&str, usize> = requirements
        .iter()
        .enumerate()
        .map(|(index, (_, identifier, ..))| (identifier.as_str(), index))
        .collect();
    let in_pack_order = |identifiers: &mut Vec<String>| {
        identifiers.sort_by_key(|identifier| {
            position
                .get(identifier.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });
    };

    // Required documents first: a missing or stale one keeps its control from current evidence.
    let mut documents: Vec<(&ControlRow, ItemRow, EvidenceItemState, Option<NaiveDate>)> = items
        .into_iter()
        .filter_map(|item| {
            let control = controls.get(&item.control_id)?;
            let (state, due_on) = item_state(
                &item.definition.0,
                EvidenceItemStatus::Active,
                item.latest_on,
                today,
                due_soon_days,
            );
            Some((control, item, state, due_on))
        })
        .collect();
    documents.sort_by(|(a, x, ..), (b, y, ..)| {
        a.title
            .cmp(&b.title)
            .then(a.id.cmp(&b.id))
            .then(x.definition.0.name.cmp(&y.definition.0.name))
            .then(x.id.cmp(&y.id))
    });
    let mut not_collected: HashMap<i64, i64> = HashMap::new();
    let mut documents_due_soon: HashSet<i64> = HashSet::new();
    for (control, _, state, _) in &documents {
        match state {
            EvidenceItemState::Missing | EvidenceItemState::Stale => {
                *not_collected.entry(control.id).or_default() += 1;
            }
            EvidenceItemState::DueSoon => {
                documents_due_soon.insert(control.id);
            }
            EvidenceItemState::Current | EvidenceItemState::NotApplicable => {}
        }
    }
    let standing = |control: &ControlRow| -> Standing {
        let uncollected = not_collected.get(&control.id).copied().unwrap_or(0);
        match control.freshness.0.state {
            FreshnessState::NeverProvided | FreshnessState::Stale => Standing::Lacking,
            _ if uncollected > 0 => Standing::Lacking,
            FreshnessState::DueSoon => Standing::DueSoon,
            FreshnessState::Current if documents_due_soon.contains(&control.id) => {
                Standing::DueSoon
            }
            FreshnessState::Current => Standing::Current,
        }
    };
    let checks_hold = |control: &ControlRow| {
        control.checks.0.iter().any(|check| {
            matches!(
                check.result,
                CheckStatus::Failed | CheckStatus::InsufficientEvidence
            )
        })
    };

    // The framework's required policies, each judged by the policies linked to its carrier.
    let mut carried: HashSet<i64> = HashSet::new();
    let mut held: HashSet<&str> = HashSet::new();
    let mut policy_units: Vec<(String, Option<PolicyGap>)> = Vec::new();
    for need in &required {
        if need.need == PolicyNeed::RequiredWhenApplicable
            && need
                .carrier
                .as_ref()
                .is_some_and(|carrier| carrier.excluded)
        {
            continue;
        }
        let linked: &[PolicyStanding] = need
            .carrier
            .as_ref()
            .and_then(|carrier| policies.get(&carrier.id))
            .map_or(&[], Vec::as_slice);
        if let Some(carrier) = &need.carrier {
            carried.insert(carrier.id);
        }
        let state = match &need.carrier {
            None => Some(PolicyGapState::ControlNotAdopted),
            Some(_) if linked.is_empty() => Some(PolicyGapState::NoPolicyLinked),
            Some(_) if linked.iter().any(PolicyStanding::in_force) => None,
            Some(_) => Some(PolicyGapState::NotInForce),
        };
        let gap = state.map(|state| {
            held.extend(need.requirements.iter().map(String::as_str));
            let mut requirements = need.requirements.clone();
            in_pack_order(&mut requirements);
            PolicyGap {
                title: need.title.clone(),
                required: true,
                state,
                policy: linked
                    .iter()
                    .min_by(|a, b| {
                        a.title()
                            .cmp(b.title())
                            .then(a.policy_id().cmp(b.policy_id()))
                    })
                    .cloned(),
                controls: need
                    .carrier
                    .iter()
                    .map(|carrier| ControlName {
                        control_id: carrier.id.to_string(),
                        title: carrier.title.clone(),
                    })
                    .collect(),
                requirements,
            }
        });
        policy_units.push((need.title.clone(), gap));
    }
    // Every other applicable mapped control: each policy linked to it must be in force.
    let policies_hold = |control: i64| {
        !carried.contains(&control)
            && policies
                .get(&control)
                .is_some_and(|linked| linked.iter().any(|policy| !policy.in_force()))
    };

    let mut states = HashMap::new();
    let mut figure = ReadinessFigure {
        met: 0,
        applicable: 0,
        percent: None,
        due_soon: 0,
        not_met: 0,
        not_applicable: 0,
    };
    let mut gaps = Vec::new();
    // Identifiers of the requirements each control is mapped to, in pack order.
    let mut cited: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, identifier, title, section) in &requirements {
        if *section {
            continue;
        }
        let mapped = by_requirement.get(id).map(Vec::as_slice).unwrap_or(&[]);
        for control in mapped {
            let cites = cited.entry(*control).or_default();
            if !cites.contains(identifier) {
                cites.push(identifier.clone());
            }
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
        } else if held.contains(identifier.as_str())
            || applicable.iter().copied().any(|control| {
                standing(control) == Standing::Lacking
                    || checks_hold(control)
                    || policies_hold(control.id)
            })
        {
            RequirementReadiness::NotMet
        } else if applicable
            .iter()
            .copied()
            .any(|control| standing(control) == Standing::DueSoon)
        {
            RequirementReadiness::DueSoon
        } else {
            RequirementReadiness::Met
        };
        match state {
            RequirementReadiness::Met => figure.met += 1,
            RequirementReadiness::DueSoon => {
                figure.met += 1;
                figure.due_soon += 1;
            }
            RequirementReadiness::NotMet => {
                figure.not_met += 1;
                gaps.push(RequirementGap {
                    identifier: identifier.clone(),
                    title: title.clone(),
                    state,
                });
            }
            RequirementReadiness::NotApplicable => figure.not_applicable += 1,
        }
        states.insert(*id, state);
    }
    figure.applicable = figure.met + figure.not_met;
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
        if standing(control) == Standing::Lacking {
            control_part.missing.push(ControlGap {
                control_id: control.id.to_string(),
                title: control.title.clone(),
                owner: control.owner.clone(),
                freshness: control.freshness.0.clone(),
                documents_not_collected: not_collected.get(&control.id).copied().unwrap_or(0),
                requirements: cites(control.id),
            });
        } else {
            control_part.met += 1;
        }
        for check in &control.checks.0 {
            match check.result {
                CheckStatus::NotApplicable => continue,
                CheckStatus::Passed => check_part.met += 1,
                CheckStatus::Failed | CheckStatus::InsufficientEvidence => {
                    check_part.missing.push(CheckGap {
                        control_id: control.id.to_string(),
                        control_title: control.title.clone(),
                        check_id: check.check_id.clone(),
                        title: check.title.clone(),
                        result: check.result,
                        checked_at: check.checked_at,
                        requirements: cites(control.id),
                        self_reported: check.self_reported.clone(),
                    });
                }
            }
            check_part.total += 1;
        }
    }

    // Each policy linked to another applicable mapped control once, with those controls.
    let mut linked: Vec<(PolicyStanding, Vec<&ControlRow>)> = Vec::new();
    for control in applicable.iter().copied() {
        if carried.contains(&control.id) {
            continue;
        }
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
    for (policy, linked_controls) in linked {
        let gap = (!policy.in_force()).then(|| {
            let mut requirements: Vec<String> = Vec::new();
            for control in linked_controls.iter().copied() {
                for identifier in cites(control.id) {
                    if !requirements.contains(&identifier) {
                        requirements.push(identifier);
                    }
                }
            }
            in_pack_order(&mut requirements);
            PolicyGap {
                title: policy.title().to_owned(),
                required: false,
                state: PolicyGapState::NotInForce,
                controls: linked_controls
                    .iter()
                    .map(|control| ControlName {
                        control_id: control.id.to_string(),
                        title: control.title.clone(),
                    })
                    .collect(),
                requirements,
                policy: Some(policy.clone()),
            }
        });
        policy_units.push((
            format!("{}\u{0}{}", policy.title(), policy.policy_id()),
            gap,
        ));
    }
    policy_units.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut policy_part = PolicyPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for (_, gap) in policy_units {
        policy_part.total += 1;
        match gap {
            Some(gap) => policy_part.missing.push(gap),
            None => policy_part.met += 1,
        }
    }

    let mut document_part = DocumentPart {
        met: 0,
        total: 0,
        missing: Vec::new(),
    };
    for (control, item, state, due_on) in documents {
        document_part.total += 1;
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
            evidence_on: item.latest_on,
            due_on,
            requirements: cites(control.id),
        });
    }

    let judged_controls = controls
        .iter()
        .map(|(id, control)| {
            let mut counts = CheckCounts::default();
            for check in &control.checks.0 {
                match check.result {
                    CheckStatus::Passed => counts.passed += 1,
                    CheckStatus::Failed => counts.failed += 1,
                    CheckStatus::InsufficientEvidence => counts.insufficient_evidence += 1,
                    CheckStatus::NotApplicable => {}
                }
            }
            (
                *id,
                (
                    control.owner.clone(),
                    ControlEvidence {
                        freshness: control.freshness.0.clone(),
                        checks: counts,
                        documents_not_collected: not_collected.get(id).copied().unwrap_or(0),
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
/// shows, with the date it was judged on ([`FrameworkReadiness::as_of`]). `None` when the
/// workspace has not recorded the pack or it is not active. `window` is the deployment's
/// due-soon window, as the route handlers receive it. An audit engagement reads its
/// framework's figure through this.
pub async fn of_pack(
    connection: &mut PgConnection,
    member: &Member,
    origin: Origin,
    framework: &str,
    edition: &str,
    window: Option<DueSoonWindow>,
) -> Result<Option<FrameworkReadiness>, ApiFailure> {
    let path = PackPath {
        origin,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    match super::recorded_pack(connection, member, &path, false).await? {
        Some(pack) if pack.active => Ok(Some(
            compute(connection, member, pack.id, &path, window)
                .await?
                .report,
        )),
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
    window: Option<Extension<DueSoonWindow>>,
    path: Result<Path<PackPath>, PathRejection>,
) -> Result<Json<ReadinessView>, ApiFailure> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let pack = active_pack(&mut tx, &member, &path, false).await?;
    let window = window.map(|Extension(window)| window);
    let readiness = compute(&mut tx, &member, pack.id, &path, window)
        .await?
        .report;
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

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 6).unwrap()
    }

    fn freshness(state: FreshnessState) -> DbJson<Freshness> {
        DbJson(Freshness { state, date: None })
    }

    fn control(
        id: i64,
        state: FreshnessState,
        excluded: bool,
        checks: &[CheckStatus],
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
                        self_reported: None,
                    })
                    .collect(),
            ),
        }
    }

    fn requirement(id: i64) -> (i64, String, String, bool) {
        (id, format!("R{id}"), format!("Requirement {id}"), false)
    }

    fn reads(
        requirements: Vec<(i64, String, String, bool)>,
        mappings: Vec<(i64, i64)>,
        controls: Vec<ControlRow>,
    ) -> Reads {
        Reads {
            as_of: epoch(),
            today: today(),
            due_soon_days: None,
            requirements,
            mappings,
            controls,
            policies: HashMap::new(),
            items: Vec::new(),
            required: Vec::new(),
        }
    }

    /// A required, active, monthly evidence item of `control`, last evidenced on `latest_on`.
    fn item(control: i64, id: &str, latest_on: Option<NaiveDate>) -> ItemRow {
        ItemRow {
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
        }
    }

    fn carrier(id: i64, excluded: bool) -> Option<CarrierRow> {
        Some(CarrierRow {
            library_entry_id: format!("entry-{id}"),
            id,
            title: format!("Control {id}"),
            excluded,
        })
    }

    fn required(
        title: &str,
        need: PolicyNeed,
        requirements: &[&str],
        carrier: Option<CarrierRow>,
    ) -> RequiredRead {
        RequiredRead {
            title: title.to_owned(),
            need,
            requirements: requirements.iter().map(|code| (*code).to_owned()).collect(),
            carrier,
        }
    }

    #[test]
    fn each_state_follows_the_rule_and_not_applicable_leaves_the_denominator() {
        let requirements = vec![
            (0, "S".to_owned(), "Section".to_owned(), true),
            requirement(1),
            requirement(2),
            requirement(3),
            requirement(4),
            requirement(5),
            requirement(6),
            requirement(7),
            requirement(8),
        ];
        // 1 met; 2 due soon; 3 never provided; 4 failed check; 5 every control excluded;
        // 6 no control; 7 one excluded and one current control; 8 stale evidence.
        let mappings = vec![
            (1, 10),
            (2, 20),
            (3, 30),
            (4, 40),
            (5, 50),
            (7, 50),
            (7, 10),
            (8, 60),
        ];
        let controls = vec![
            control(10, FreshnessState::Current, false, &[CheckStatus::Passed]),
            control(20, FreshnessState::DueSoon, false, &[]),
            control(30, FreshnessState::NeverProvided, false, &[]),
            control(
                40,
                FreshnessState::Current,
                false,
                &[CheckStatus::Failed, CheckStatus::NotApplicable],
            ),
            control(50, FreshnessState::NeverProvided, true, &[]),
            control(60, FreshnessState::Stale, false, &[]),
        ];
        let judged = judge(reads(requirements, mappings, controls));
        let state = |id: i64| judged.requirements[&id];
        assert_eq!(state(1), RequirementReadiness::Met);
        assert_eq!(state(2), RequirementReadiness::DueSoon);
        assert_eq!(state(3), RequirementReadiness::NotMet);
        assert_eq!(state(4), RequirementReadiness::NotMet);
        assert_eq!(state(5), RequirementReadiness::NotApplicable);
        assert_eq!(state(6), RequirementReadiness::NotMet);
        assert_eq!(state(7), RequirementReadiness::Met);
        assert_eq!(state(8), RequirementReadiness::NotMet);
        assert!(!judged.requirements.contains_key(&0));
        // Due soon counts as met and is also counted on its own; stale is not met.
        assert_eq!(
            judged.report.figure,
            ReadinessFigure {
                met: 3,
                applicable: 7,
                percent: Some(42),
                due_soon: 1,
                not_met: 4,
                not_applicable: 1,
            }
        );
        let report = &judged.report;
        assert_eq!((report.controls.met, report.controls.total), (3, 5));
        let missing: Vec<&str> = report
            .controls
            .missing
            .iter()
            .map(|gap| gap.control_id.as_str())
            .collect();
        assert_eq!(missing, ["30", "60"]);
        assert_eq!((report.checks.met, report.checks.total), (1, 2));
        assert_eq!(report.checks.missing.len(), 1);
        assert_eq!(report.checks.missing[0].requirements, ["R4"]);
        let unmet: Vec<(&str, RequirementReadiness)> = report
            .requirements
            .iter()
            .map(|gap| (gap.identifier.as_str(), gap.state))
            .collect();
        assert_eq!(
            unmet,
            [
                ("R3", RequirementReadiness::NotMet),
                ("R4", RequirementReadiness::NotMet),
                ("R6", RequirementReadiness::NotMet),
                ("R8", RequirementReadiness::NotMet),
            ]
        );
    }

    #[test]
    fn a_missing_or_stale_required_document_holds_its_control_and_requirements_back() {
        let mut read = reads(
            (1..=4).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30), (4, 40)],
            vec![
                control(10, FreshnessState::Current, false, &[CheckStatus::Passed]),
                control(20, FreshnessState::Current, false, &[CheckStatus::Passed]),
                control(30, FreshnessState::Current, false, &[]),
                control(40, FreshnessState::Current, false, &[]),
            ],
        );
        read.due_soon_days = Some(14);
        read.items = vec![
            item(10, "1", NaiveDate::from_ymd_opt(2026, 12, 1)),
            item(20, "2", None),
            item(30, "3", NaiveDate::from_ymd_opt(2026, 9, 1)),
            item(40, "4", NaiveDate::from_ymd_opt(2026, 11, 11)),
        ];
        let judged = judge(read);
        assert_eq!(judged.requirements[&1], RequirementReadiness::Met);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&3], RequirementReadiness::NotMet);
        // A required document due again within the window counts as met, and due soon.
        assert_eq!(judged.requirements[&4], RequirementReadiness::DueSoon);
        let report = &judged.report;
        assert_eq!(
            (
                report.figure.met,
                report.figure.due_soon,
                report.figure.not_met
            ),
            (2, 1, 2)
        );
        let missing: Vec<(&str, i64)> = report
            .controls
            .missing
            .iter()
            .map(|gap| (gap.control_id.as_str(), gap.documents_not_collected))
            .collect();
        assert_eq!(missing, [("20", 1), ("30", 1)]);
        assert_eq!((report.controls.met, report.controls.total), (2, 4));
        assert_eq!(judged.controls[&20].1.documents_not_collected, 1);
        assert_eq!(judged.controls[&10].1.documents_not_collected, 0);
        assert_eq!(
            (
                report.evidence_documents.met,
                report.evidence_documents.total
            ),
            (2, 4)
        );
        let documents: Vec<(
            &str,
            EvidenceItemState,
            Option<NaiveDate>,
            Option<NaiveDate>,
        )> = report
            .evidence_documents
            .missing
            .iter()
            .map(|gap| (gap.item_id.as_str(), gap.state, gap.evidence_on, gap.due_on))
            .collect();
        assert_eq!(
            documents,
            [
                ("2", EvidenceItemState::Missing, None, None),
                (
                    "3",
                    EvidenceItemState::Stale,
                    NaiveDate::from_ymd_opt(2026, 9, 1),
                    NaiveDate::from_ymd_opt(2026, 10, 1)
                ),
            ]
        );
    }

    #[test]
    fn a_linked_policy_not_in_force_holds_a_requirement_back() {
        let mut read = reads(
            (1..=2).map(requirement).collect(),
            vec![(1, 10), (2, 20), (2, 10)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(20, FreshnessState::Current, false, &[]),
            ],
        );
        read.policies = HashMap::from([
            (
                10,
                vec![
                    policy_links::example_standing("1", "Access policy", true),
                    policy_links::example_standing("2", "Change policy", false),
                ],
            ),
            (
                20,
                vec![
                    policy_links::example_standing("1", "Access policy", true),
                    policy_links::example_standing("2", "Change policy", false),
                ],
            ),
        ]);
        let judged = judge(read);
        assert_eq!(judged.requirements[&1], RequirementReadiness::NotMet);
        assert_eq!(judged.requirements[&2], RequirementReadiness::NotMet);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (1, 2));
        let gap = &report.policies.missing[0];
        assert_eq!(
            gap.policy.as_ref().map(PolicyStanding::policy_id),
            Some("2")
        );
        assert_eq!(
            (gap.required, gap.state),
            (false, PolicyGapState::NotInForce)
        );
        // Linked to two controls, it lists their requirements once each, in pack order.
        assert_eq!(gap.requirements, ["R1", "R2"]);
    }

    #[test]
    fn required_policies_hold_back_the_requirements_they_list_whether_linked_or_not() {
        let mut read = reads(
            (1..=6).map(requirement).collect(),
            vec![(1, 10), (2, 20), (3, 30), (4, 40), (5, 50), (6, 70)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(20, FreshnessState::Current, false, &[]),
                control(30, FreshnessState::Current, false, &[]),
                control(40, FreshnessState::Current, true, &[]),
                control(50, FreshnessState::Current, false, &[]),
                control(70, FreshnessState::Current, false, &[]),
            ],
        );
        read.policies = HashMap::from([
            (
                10,
                vec![
                    policy_links::example_standing("1", "Access policy v2", false),
                    policy_links::example_standing("2", "Access policy", true),
                ],
            ),
            (
                80,
                vec![policy_links::example_standing("3", "Draft policy", false)],
            ),
        ]);
        read.required = vec![
            required(
                "Access policy",
                PolicyNeed::Required,
                &["R1"],
                carrier(10, false),
            ),
            required(
                "Change policy",
                PolicyNeed::ExpectedByAuditors,
                &["R2"],
                None,
            ),
            required(
                "Backup policy",
                PolicyNeed::Required,
                &["R3"],
                carrier(60, false),
            ),
            required(
                "Supplier policy",
                PolicyNeed::RequiredWhenApplicable,
                &["R5"],
                carrier(40, true),
            ),
            required(
                "Draft policy",
                PolicyNeed::Required,
                &["R6", "R3"],
                carrier(80, false),
            ),
        ];
        let judged = judge(read);
        let state = |id: i64| judged.requirements[&id];
        // The carrier's draft is judged with the required policy it carries, which is in force.
        assert_eq!(state(1), RequirementReadiness::Met);
        assert_eq!(state(2), RequirementReadiness::NotMet);
        assert_eq!(state(3), RequirementReadiness::NotMet);
        assert_eq!(state(4), RequirementReadiness::NotApplicable);
        // A required-when-applicable policy whose control is excluded drops out.
        assert_eq!(state(5), RequirementReadiness::Met);
        assert_eq!(state(6), RequirementReadiness::NotMet);
        let report = &judged.report;
        assert_eq!((report.policies.met, report.policies.total), (1, 4));
        type Row<'a> = (
            &'a str,
            PolicyGapState,
            Option<&'a str>,
            Vec<&'a str>,
            &'a [String],
        );
        let missing: Vec<Row> = report
            .policies
            .missing
            .iter()
            .map(|gap| {
                assert!(gap.required);
                (
                    gap.title.as_str(),
                    gap.state,
                    gap.policy.as_ref().map(PolicyStanding::policy_id),
                    gap.controls
                        .iter()
                        .map(|control| control.control_id.as_str())
                        .collect(),
                    gap.requirements.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            missing,
            [
                (
                    "Backup policy",
                    PolicyGapState::NoPolicyLinked,
                    None,
                    vec!["60"],
                    &["R3".to_owned()][..]
                ),
                (
                    "Change policy",
                    PolicyGapState::ControlNotAdopted,
                    None,
                    vec![],
                    &["R2".to_owned()][..]
                ),
                (
                    "Draft policy",
                    PolicyGapState::NotInForce,
                    Some("3"),
                    vec!["80"],
                    &["R3".to_owned(), "R6".to_owned()][..]
                ),
            ]
        );
    }

    #[test]
    fn a_percentage_is_rounded_down_and_absent_when_nothing_applies() {
        let requirements: Vec<_> = (1..=3).map(requirement).collect();
        let judged = judge(reads(
            requirements.clone(),
            vec![(1, 10), (2, 10), (3, 30)],
            vec![
                control(10, FreshnessState::Current, false, &[]),
                control(30, FreshnessState::Stale, false, &[]),
            ],
        ));
        assert_eq!(judged.report.figure.percent, Some(66));
        let judged = judge(reads(
            requirements[..1].to_vec(),
            vec![(1, 50)],
            vec![control(50, FreshnessState::Current, true, &[])],
        ));
        assert_eq!(judged.report.figure.percent, None);
        assert_eq!(judged.report.figure.not_applicable, 1);
    }
}
