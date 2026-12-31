//! Requirement gap view and control-to-requirement mappings.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as JsonColumn};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, WriteBinding, active_pack,
    applicability::{self, Applicability},
    editions,
    format::RequirementDetails,
    levels::{self, FrameworkLevels},
    packs,
    readiness::{self, ControlEvidence, PreloadedPack, RequirementReadiness},
    section_sums_up,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    config::DueSoonWindow,
    control_register::{
        ControlQuery, PAGE_SIZE,
        framework_references::Framework,
        policies::links::PolicyStanding,
        retirement::require_not_retired,
        revisions::{current_revision, require_control},
        starter_controls::adoption::{self as starter_adoption, NotAdoptedEntry},
    },
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    people::PersonRef,
    validation::positive_id,
};

/// Current owner and applicability of a control, from its latest revision.
pub(super) const CONTROL_SNAPSHOT: &str = "LEFT JOIN LATERAL (
             SELECT r.definition FROM program_control_revisions r
             WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest ON TRUE";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequirementState {
    /// No control is mapped to this requirement.
    NoControl,
    /// At least one control is mapped.
    Mapped,
    /// Decided as not applicable, whatever is mapped to it.
    NotApplicable,
    /// Outside the level the workspace works towards, whatever is mapped to it.
    OutsideLevel,
    /// Groups other requirements; its children carry the state.
    Section,
}

#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MappedControl {
    #[serde(skip)]
    requirement_id: i64,
    #[serde(skip)]
    control_row_id: i64,
    #[serde(skip)]
    retired: bool,
    control_id: String,
    title: String,
    owner_member_id: String,
    applicability: String,
    /// Control revision that was current when the mapping was recorded.
    control_revision: i32,
    mapped_by_member_id: String,
    mapped_at: DateTime<Utc>,
    /// The control's owner by name.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<PersonRef>,
    /// The control's evidence today, as readiness judges it.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<ControlEvidence>,
}

#[derive(FromRow)]
struct RequirementRow {
    id: i64,
    identifier: String,
    title: String,
    parent_identifier: Option<String>,
    description: Option<String>,
    section: bool,
    details: Option<JsonColumn<RequirementDetails>>,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Requirement {
    identifier: String,
    title: String,
    #[schema(required = true)]
    parent: Option<String>,
    #[schema(required = true)]
    description: Option<String>,
    /// What the pack's source says about the requirement, when it says anything.
    #[serde(skip_serializing_if = "RequirementDetails::is_empty")]
    #[schema(required = false)]
    details: RequirementDetails,
    state: RequirementState,
    /// Where the requirement stands under the readiness rule. A section has none, except an ISO/IEC
    /// 27001 clause, which sums up the sub-clauses inside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    readiness: Option<RequirementReadiness>,
    /// The controls mapped to it. On a section, the ones mapped before a release divided it, which
    /// count for none of the requirements inside it until the team maps them there.
    controls: Vec<MappedControl>,
    /// Number of retired controls still mapped to this requirement when no active control is mapped.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[schema(required = false)]
    retired_control_count: i64,
    /// Starter controls for this requirement the team chose not to adopt.
    not_adopted: Vec<NotAdoptedEntry>,
    /// Policies currently linked to the mapped controls, each once.
    policies: Vec<PolicyStanding>,
    /// What was decided about whether it applies, if anything ever was.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    applicability: Option<Applicability>,
    /// Whether an approver may decide here that it does not apply. False on a section, an ISO
    /// management system clause and an Annex A control of ISO/IEC 27001.
    decided_here: bool,
}

#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StateCounts {
    no_control: usize,
    mapped: usize,
    not_applicable: usize,
    /// Requirements outside the level the workspace works towards.
    #[serde(skip_serializing_if = "is_none_counted")]
    #[schema(required = false)]
    outside_level: usize,
}

fn is_none_counted(count: &usize) -> bool {
    *count == 0
}

/// A free-text citation on a control that is not yet mapped to this pack.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnmappedCitation {
    control_id: String,
    control_title: String,
    edition: String,
    reference_code: String,
    /// The pack requirement whose identifier matches the citation, if any.
    #[schema(required = true)]
    requirement_identifier: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GapView {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(super) superseded: bool,
    access: Member,
    pack: packs::PackSummary,
    /// A later edition of this framework that the workspace can move to.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    later_edition: Option<String>,
    /// The edition in use in place of this earlier one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    edition_in_use: Option<String>,
    /// Editions of this framework that this one took the place of, the latest first. They stay
    /// readable but are listed nowhere else.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    earlier_editions: Vec<String>,
    /// Counts over the whole pack, independent of the filters.
    counts: StateCounts,
    /// Requirements in pack order after filters; the ancestors of each match are kept for context.
    requirements: Vec<Requirement>,
    unmapped_citations: Vec<UnmappedCitation>,
    /// The levels the framework sorts its requirements into, and the one in force. Absent on a preview
    /// and on a framework without levels.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    levels: Option<FrameworkLevels>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GapQuery {
    state: Option<RequirementState>,
    section: Option<String>,
    preview: Option<bool>,
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/requirements",
    operation_id = "listFrameworkPackRequirements",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("state" = Option<RequirementState>, Query, description = "Only requirements in this state"),
        ("section" = Option<String>, Query, description = "Only this requirement and its descendants"),
        ("preview" = Option<bool>, Query, description = "Preview an inactive framework's requirements without activating it")
    ),
    responses(
        (status = 200, description = "Requirement tree with mapped controls and a No control state", body = GapView),
        (status = 400, description = "Invalid filter", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "Requirements could not be read", body = ApiError)
    )
)]
pub async fn requirements(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    path: Result<Path<PackPath>, PathRejection>,
    query: Result<Query<GapQuery>, QueryRejection>,
) -> Result<Json<GapView>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Query(query) = query.map_err(|_| invalid())?;
    let target =
        packs::requirements_target(&mut tx, &member, &path, query.preview == Some(true)).await?;
    let pack = match target {
        packs::PackTargetBase::Active(pack) => pack,
        packs::PackTargetBase::InactiveRecorded { id, summary } => {
            let rows = sqlx::query_as::<_, RequirementRow>(sqlx::AssertSqlSafe(format!(
                "SELECT r.id, r.identifier, r.title, r.parent_identifier, r.description, r.details,
                        {REQUIREMENT_IS_SECTION} AS section
                 FROM framework_pack_requirements r WHERE r.workspace_id = $1 AND r.pack_id = $2
                 ORDER BY r.position"
            )))
            .bind(&member.workspace_id)
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            tx.commit().await.map_err(database_unavailable)?;
            return preview_response(member, summary, rows, &query);
        }
        packs::PackTargetBase::InactiveShipped(valid) => {
            tx.commit().await.map_err(database_unavailable)?;
            let mappable = valid.mappable();
            let rows: Vec<RequirementRow> = valid
                .file
                .requirements
                .iter()
                .enumerate()
                .map(|(index, entry)| RequirementRow {
                    id: index as i64,
                    identifier: entry.identifier.clone(),
                    title: entry.title.clone(),
                    parent_identifier: entry.parent.clone(),
                    description: entry.description.clone(),
                    section: !mappable.contains(entry.identifier.as_str()),
                    details: (!entry.details.is_empty()).then(|| JsonColumn(entry.details.clone())),
                })
                .collect();
            return preview_response(member, packs::unrecorded(valid), rows, &query);
        }
    };
    let rows = sqlx::query_as::<_, RequirementRow>(sqlx::AssertSqlSafe(format!(
        "SELECT r.id, r.identifier, r.title, r.parent_identifier, r.description, r.details,
                {REQUIREMENT_IS_SECTION} AS section
         FROM framework_pack_requirements r WHERE r.workspace_id = $1 AND r.pack_id = $2
         ORDER BY r.position"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let all_mappings = sqlx::query_as::<_, MappedControl>(sqlx::AssertSqlSafe(format!(
        "SELECT m.requirement_id, m.control_id AS control_row_id,
                (c.retired_at IS NOT NULL) AS retired, c.id::text AS control_id,
                COALESCE(latest.definition->>'title', c.title) AS title,
                COALESCE(latest.definition->>'ownerMemberId', c.owner_member_id) AS owner_member_id,
                COALESCE(latest.definition->>'applicability', c.applicability::text) AS applicability,
                m.control_revision, m.mapped_by_member_id, m.mapped_at
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         {CONTROL_SNAPSHOT}
         WHERE m.workspace_id = $1 AND r.pack_id = $2
           AND m.unmapped_at IS NULL
         ORDER BY m.id"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let mut mappings = Vec::with_capacity(all_mappings.len());
    let mut retired_ids: HashMap<i64, HashSet<i64>> = HashMap::new();
    for mapping in all_mappings {
        if mapping.retired {
            retired_ids
                .entry(mapping.requirement_id)
                .or_default()
                .insert(mapping.control_row_id);
        } else {
            mappings.push(mapping);
        }
    }
    let retired_controls: HashMap<i64, i64> = retired_ids
        .into_iter()
        .map(|(req_id, ids)| (req_id, ids.len() as i64))
        .collect();
    let unmapped_citations = if pack.has_legacy_framework {
        sqlx::query_as::<_, UnmappedCitation>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT c.id::text AS control_id,
                    COALESCE(latest.definition->>'title', c.title) AS control_title,
                    f.edition, f.reference_code, r.identifier AS requirement_identifier
             FROM framework_packs p
             JOIN control_framework_references f
               ON f.workspace_id = p.workspace_id AND f.framework = p.legacy_framework
             JOIN program_controls c ON (c.workspace_id, c.id) = (f.workspace_id, f.control_id)
             {CONTROL_SNAPSHOT}
             LEFT JOIN framework_pack_requirements r
               ON (r.workspace_id, r.pack_id) = (p.workspace_id, p.id) AND upper(r.identifier) = f.reference_code
             WHERE p.workspace_id = $1 AND p.id = $2
               AND c.retired_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM framework_requirement_mappings m
                   JOIN framework_pack_requirements mapped
                     ON (mapped.workspace_id, mapped.id) = (m.workspace_id, m.requirement_id)
                   WHERE (mapped.workspace_id, mapped.pack_id) = (r.workspace_id, r.pack_id)
                     AND m.control_id = c.id AND m.unmapped_at IS NULL
                     AND (mapped.identifier = r.identifier
                          -- A citation of a whole clause is answered by a mapping inside it.
                          OR starts_with(mapped.identifier, r.identifier || '.'))
               )
             ORDER BY f.reference_code, control_id"
        )))
        .bind(&member.workspace_id)
        .bind(pack.id)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?
    } else {
        Vec::new()
    };
    let window = window.map(|Extension(window)| window);
    let preloaded = PreloadedPack {
        requirements: rows
            .iter()
            .map(|row| {
                (
                    row.id,
                    row.identifier.clone(),
                    row.title.clone(),
                    row.section,
                )
            })
            .collect(),
        mappings: mappings
            .iter()
            .map(|mapping| (mapping.requirement_id, mapping.control_row_id))
            .collect(),
        retired_controls: retired_controls.clone(),
    };
    let judged = readiness::compute_with_preloaded(
        &mut tx, &member, pack.id, &path, window, preloaded, true,
    )
    .await?;
    let mut not_adopted = if path.origin == Origin::Shipped {
        starter_adoption::not_adopted(&mut tx, &member, &path.framework, &path.edition).await?
    } else {
        HashMap::new()
    };
    let later_edition = if pack.summary.superseded {
        None
    } else {
        editions::later_edition(&mut tx, &member, &path, pack.id).await?
    };
    let edition_in_use = if pack.summary.superseded {
        editions::edition_in_use(
            &mut tx,
            &member.workspace_id,
            path.origin,
            &path.framework,
            &path.edition,
        )
        .await?
    } else {
        None
    };
    let earlier_editions = editions::earlier_editions(&mut tx, &member, &path, pack.id).await?;
    let mut decided = applicability::of_pack(&mut tx, &member.workspace_id, pack.id).await?;
    let levels = levels::of_pack(&mut tx, &member.workspace_id, &path, pack.id).await?;
    tx.commit().await.map_err(database_unavailable)?;

    let mut by_requirement: HashMap<i64, Vec<MappedControl>> = HashMap::new();
    for mut mapping in mappings {
        if let Some((owner, evidence)) = judged.controls.get(&mapping.control_row_id) {
            mapping.owner = owner.clone();
            mapping.evidence = Some(evidence.clone());
        }
        by_requirement
            .entry(mapping.requirement_id)
            .or_default()
            .push(mapping);
    }
    let section = match query.section.as_deref() {
        Some(section) => Some(subtree(&rows, section).ok_or_else(invalid)?),
        None => None,
    };
    let mut counts = StateCounts::default();
    let mut requirements = Vec::with_capacity(rows.len());
    for row in &rows {
        let controls = by_requirement.remove(&row.id).unwrap_or_default();
        let applicability = decided.remove(&row.id);
        let state = if row.section {
            RequirementState::Section
        } else if applicability
            .as_ref()
            .is_some_and(|decided| decided.not_applicable)
        {
            counts.not_applicable += 1;
            RequirementState::NotApplicable
        } else if judged.requirements.get(&row.id) == Some(&RequirementReadiness::OutsideLevel) {
            counts.outside_level += 1;
            RequirementState::OutsideLevel
        } else if controls.is_empty() {
            counts.no_control += 1;
            RequirementState::NoControl
        } else {
            counts.mapped += 1;
            RequirementState::Mapped
        };
        let mut requirement_policies: BTreeMap<(i64, &str), &PolicyStanding> = BTreeMap::new();
        for control in &controls {
            if let Some(linked) = judged.policies_by_control.get(&control.control_row_id) {
                for policy in linked {
                    let key = (
                        policy.policy_id().parse::<i64>().unwrap_or(i64::MAX),
                        policy.policy_id(),
                    );
                    requirement_policies.entry(key).or_insert(policy);
                }
            }
        }
        let policies = requirement_policies.into_values().cloned().collect();
        let retired_control_count = if controls.is_empty() {
            retired_controls.get(&row.id).copied().unwrap_or(0)
        } else {
            0
        };
        requirements.push(Requirement {
            identifier: row.identifier.clone(),
            title: row.title.clone(),
            parent: row.parent_identifier.clone(),
            description: row.description.clone(),
            details: row
                .details
                .as_ref()
                .map(|details| details.0.clone())
                .unwrap_or_default(),
            state,
            readiness: if row.section && section_sums_up(&path, &row.identifier) {
                subtree(&rows, &row.identifier).and_then(|inside| {
                    RequirementReadiness::of_group(rows.iter().filter_map(|other| {
                        let state = judged.requirements.get(&other.id).copied()?;
                        inside.contains(other.identifier.as_str()).then_some(state)
                    }))
                })
            } else {
                judged.requirements.get(&row.id).copied()
            },
            controls,
            retired_control_count,
            not_adopted: not_adopted.remove(&row.identifier).unwrap_or_default(),
            policies,
            applicability,
            decided_here: !row.section && applicability::refusal(&path, &row.identifier).is_none(),
        });
    }
    let summary = pack
        .summary
        .with_counts(
            (counts.mapped + counts.no_control) as i64,
            counts.mapped as i64,
        )
        .with_readiness(Some(judged.report.figure().clone()));
    if let Some(section) = &section {
        requirements.retain(|requirement| section.contains(requirement.identifier.as_str()));
    }
    if let Some(wanted) = query
        .state
        .filter(|state| *state != RequirementState::Section)
    {
        let keep: HashSet<String> = requirements
            .iter()
            .filter(|requirement| requirement.state == wanted)
            .flat_map(|requirement| ancestors(&rows, &requirement.identifier))
            .collect();
        requirements.retain(|requirement| keep.contains(&requirement.identifier));
    }
    Ok(Json(GapView {
        later_edition,
        edition_in_use,
        earlier_editions,
        superseded: summary.superseded,
        access: member,
        pack: summary,
        counts,
        requirements,
        unmapped_citations,
        levels,
    }))
}

fn preview_response(
    access: Member,
    summary: packs::PackSummary,
    rows: Vec<RequirementRow>,
    query: &GapQuery,
) -> Result<Json<GapView>, AppError> {
    let section = match query.section.as_deref() {
        Some(section) => Some(subtree(&rows, section).ok_or_else(invalid)?),
        None => None,
    };
    let mut counts = StateCounts::default();
    let mut requirements = Vec::with_capacity(rows.len());
    for row in &rows {
        let state = if row.section {
            RequirementState::Section
        } else {
            counts.no_control += 1;
            RequirementState::NoControl
        };
        requirements.push(Requirement {
            identifier: row.identifier.clone(),
            title: row.title.clone(),
            parent: row.parent_identifier.clone(),
            description: row.description.clone(),
            details: row
                .details
                .as_ref()
                .map(|details| details.0.clone())
                .unwrap_or_default(),
            state,
            readiness: None,
            controls: Vec::new(),
            retired_control_count: 0,
            not_adopted: Vec::new(),
            policies: Vec::new(),
            applicability: None,
            decided_here: false,
        });
    }
    let summary = summary.with_counts(counts.no_control as i64, 0);
    if let Some(section) = &section {
        requirements.retain(|requirement| section.contains(requirement.identifier.as_str()));
    }
    if let Some(wanted) = query
        .state
        .filter(|state| *state != RequirementState::Section)
    {
        let keep: HashSet<String> = requirements
            .iter()
            .filter(|requirement| requirement.state == wanted)
            .flat_map(|requirement| ancestors(&rows, &requirement.identifier))
            .collect();
        requirements.retain(|requirement| keep.contains(&requirement.identifier));
    }
    Ok(Json(GapView {
        later_edition: None,
        edition_in_use: None,
        earlier_editions: Vec::new(),
        superseded: summary.superseded,
        access,
        pack: summary,
        counts,
        requirements,
        unmapped_citations: Vec::new(),
        levels: None,
    }))
}

fn subtree<'a>(rows: &'a [RequirementRow], root: &str) -> Option<HashSet<&'a str>> {
    let root = rows.iter().find(|row| row.identifier == root)?;
    let mut members = HashSet::from([root.identifier.as_str()]);
    // Rows are in pack order but parents may follow children, so repeat until stable.
    loop {
        let before = members.len();
        for row in rows {
            if row
                .parent_identifier
                .as_deref()
                .is_some_and(|parent| members.contains(parent))
            {
                members.insert(row.identifier.as_str());
            }
        }
        if members.len() == before {
            return Some(members);
        }
    }
}

fn ancestors(rows: &[RequirementRow], identifier: &str) -> Vec<String> {
    let mut chain = vec![identifier.to_owned()];
    let mut current = identifier;
    while let Some(parent) = rows
        .iter()
        .find(|row| row.identifier == current)
        .and_then(|row| row.parent_identifier.as_deref())
    {
        if chain.iter().any(|seen| seen == parent) {
            break;
        }
        chain.push(parent.to_owned());
        current = parent;
    }
    chain
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MapControl {
    #[serde(flatten)]
    binding: WriteBinding,
    requirement_identifier: String,
    control_id: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Mapping {
    id: String,
    requirement_identifier: String,
    control_id: String,
    control_revision: i32,
    mapped_by_member_id: String,
    mapped_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct MappingResponse {
    access: Member,
    mapping: Mapping,
}

const MAPPING_FIELDS: &str = "m.id::text AS id, r.identifier AS requirement_identifier,
    m.control_id::text AS control_id, m.control_revision, m.mapped_by_member_id, m.mapped_at";

#[derive(FromRow)]
struct ReplayMapping {
    pack_id: i64,
    id: String,
    requirement_identifier: String,
    control_id: String,
    control_revision: i32,
    mapped_by_member_id: String,
    mapped_at: DateTime<Utc>,
    ended: bool,
}

impl From<ReplayMapping> for Mapping {
    fn from(row: ReplayMapping) -> Self {
        Self {
            id: row.id,
            requirement_identifier: row.requirement_identifier,
            control_id: row.control_id,
            control_revision: row.control_revision,
            mapped_by_member_id: row.mapped_by_member_id,
            mapped_at: row.mapped_at,
        }
    }
}

pub(super) async fn record_mapping_event(
    connection: &mut PgConnection,
    member: &Member,
    control: i64,
    control_revision: i32,
    kind: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, control_id, control_revision)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(control)
    .bind(control_revision)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/framework-packs/{origin}/{framework}/{edition}/mappings",
    operation_id = "mapControlToFrameworkRequirement",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    request_body = MapControl,
    responses(
        (status = 200, description = "The control was already mapped to this requirement", body = MappingResponse),
        (status = 201, description = "Mapping recorded against the control's current revision", body = MappingResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Pack, requirement or control unavailable in this scope", body = ApiError),
        (status = 409, description = "Pack inactive, requirement is a section, or request ID reused", body = ApiError),
        (status = 500, description = "The mapping could not be recorded", body = ApiError)
    )
)]
pub async fn map(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<MapControl>, JsonRejection>,
) -> Result<(StatusCode, Json<MappingResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let control_id = positive_id(&input.control_id)?;
    let pack = active_pack(&mut tx, &member, &path, true).await?;
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }

    let replay = sqlx::query_as::<_, ReplayMapping>(sqlx::AssertSqlSafe(format!(
        "SELECT r.pack_id, {MAPPING_FIELDS}, m.unmapped_at IS NOT NULL AS ended
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND m.mapped_by_member_id = $2 AND m.request_id = $3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some(replay) = replay {
        if replay.ended
            || replay.pack_id != pack.id
            || replay.requirement_identifier != input.requirement_identifier
            || replay.control_id != input.control_id
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(MappingResponse {
                access: member,
                mapping: replay.into(),
            }),
        ));
    }

    let requirement = sqlx::query_as::<_, (i64, bool)>(sqlx::AssertSqlSafe(format!(
        "SELECT r.id, {REQUIREMENT_IS_SECTION} FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = $3"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(&input.requirement_identifier)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some((requirement_id, is_section)) = requirement else {
        return Err(not_found());
    };
    // A section takes no new mapping. One made before a release divided it, which a member then
    // removed, can be restored.
    if is_section
        && !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM framework_requirement_mappings
                 WHERE (workspace_id, requirement_id, control_id) = ($1, $2, $3)
                   AND unmapped_by_member_id IS NOT NULL
             )",
        )
        .bind(&member.workspace_id)
        .bind(requirement_id)
        .bind(control_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?
    {
        return Err(conflict(ErrorCode::RequirementIsSection));
    }
    require_control(&mut tx, &member, control_id, true).await?;
    require_not_retired(&mut tx, &member, control_id).await?;
    let revision = current_revision(&mut tx, &member, control_id).await?;
    // Insert a new mapping or re-open an ended row in place, keeping its original mapped_at,
    // control_revision and mapped_by_member_id so undo and remapping never duplicate rows.
    let created = sqlx::query_scalar::<_, i64>(
        "INSERT INTO framework_requirement_mappings
            (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, requirement_id, control_id)
         DO UPDATE SET unmapped_at = NULL, unmapped_by_member_id = NULL
         WHERE framework_requirement_mappings.unmapped_at IS NOT NULL
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(requirement_id)
    .bind(control_id)
    .bind(revision)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;
    if created.is_some() {
        record_mapping_event(
            &mut tx,
            &member,
            control_id,
            revision,
            "framework_requirement_mapped",
        )
        .await?;
    }
    let mapping = sqlx::query_as::<_, Mapping>(sqlx::AssertSqlSafe(format!(
        "SELECT {MAPPING_FIELDS} FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND m.requirement_id = $2 AND m.control_id = $3
           AND m.unmapped_at IS NULL"
    )))
    .bind(&member.workspace_id)
    .bind(requirement_id)
    .bind(control_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let status = if created.is_some() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(MappingResponse {
            access: member,
            mapping,
        }),
    ))
}

/// Identifies one control-to-requirement mapping of one pack version from the route.
#[derive(Deserialize)]
pub struct MappingPath {
    origin: Origin,
    framework: String,
    edition: String,
    requirement_identifier: String,
    control_id: String,
}

#[utoipa::path(
    delete, path = "/api/framework-packs/{origin}/{framework}/{edition}/mappings/{requirement_identifier}/{control_id}",
    operation_id = "unmapControlFromFrameworkRequirement",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("requirement_identifier" = String, Path, description = "Requirement identifier"),
        ("control_id" = String, Path, description = "Control ID")
    ),
    responses(
        (status = 200, description = "Mapping removed from this active framework pack", body = MappingResponse),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Pack, requirement, control or mapping unavailable in this scope", body = ApiError),
        (status = 409, description = "Pack inactive", body = ApiError),
        (status = 500, description = "The mapping could not be removed", body = ApiError)
    )
)]
pub async fn unmap(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<MappingPath>, PathRejection>,
) -> Result<Json<MappingResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let control_id = positive_id(&path.control_id)?;
    let pack_path = PackPath {
        origin: path.origin,
        framework: path.framework,
        edition: path.edition,
    };
    let pack = active_pack(&mut tx, &member, &pack_path, true).await?;
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }
    // A section can still hold a mapping made before a release divided it; that one may end too.
    let requirement_id = sqlx::query_scalar::<_, i64>(
        "SELECT r.id FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = $3",
    )
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(&path.requirement_identifier)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    require_control(&mut tx, &member, control_id, true).await?;
    require_not_retired(&mut tx, &member, control_id).await?;
    let mapping = sqlx::query_as::<_, Mapping>(sqlx::AssertSqlSafe(format!(
        "UPDATE framework_requirement_mappings m
         SET unmapped_at = statement_timestamp(), unmapped_by_member_id = $4
         FROM framework_pack_requirements r
         WHERE m.workspace_id = $1 AND m.requirement_id = $2 AND m.control_id = $3
           AND m.unmapped_at IS NULL
           AND (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         RETURNING {MAPPING_FIELDS}"
    )))
    .bind(&member.workspace_id)
    .bind(requirement_id)
    .bind(control_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    let revision = current_revision(&mut tx, &member, control_id).await?;
    record_mapping_event(
        &mut tx,
        &member,
        control_id,
        revision,
        "framework_requirement_unmapped",
    )
    .await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(MappingResponse {
        access: member,
        mapping,
    }))
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlRequirement {
    #[serde(skip)]
    mapping_id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    pack_name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(super) superseded: bool,
    pack_active: bool,
    /// The framework the pack's requirements are also recorded under as free-text citations, if any.
    #[schema(required = true)]
    legacy_framework: Option<Framework>,
    requirement_identifier: String,
    requirement_title: String,
    control_revision: i32,
    mapped_by_member_id: String,
    mapped_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlRequirementPage {
    access: Member,
    requirements: Vec<ControlRequirement>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/framework-packs/controls/{id}/requirements",
    operation_id = "listControlFrameworkRequirements",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 pack requirements mapped to the control, newest mapping first, including packs now inactive", body = ControlRequirementPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Mappings could not be read", body = ApiError)
    )
)]
pub async fn for_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ControlRequirementPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut requirements = sqlx::query_as::<_, ControlRequirement>(
        "SELECT m.id AS mapping_id, p.origin, p.framework, p.edition, p.name AS pack_name, p.superseded,
                COALESCE((SELECT a.active FROM framework_pack_activations a
                          WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                          ORDER BY a.id DESC LIMIT 1), false) AS pack_active,
                p.legacy_framework,
                r.identifier AS requirement_identifier, r.title AS requirement_title,
                m.control_revision, m.mapped_by_member_id, m.mapped_at
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE m.workspace_id = $1 AND m.control_id = $2 AND m.unmapped_at IS NULL
           AND ($3::bigint IS NULL OR m.id < $3)
         ORDER BY m.id DESC LIMIT $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let next_before = if requirements.len() > PAGE_SIZE {
        requirements.truncate(PAGE_SIZE);
        requirements
            .last()
            .map(|requirement| requirement.mapping_id.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ControlRequirementPage {
        access: member,
        requirements,
        next_before,
    }))
}
