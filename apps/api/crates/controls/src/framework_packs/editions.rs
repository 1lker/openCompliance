//! Moves a workspace from one edition of a framework to another: what changed between the two, and
//! where the controls mapped to the earlier edition go. The earlier edition keeps its mappings and
//! becomes read-only, so a past audit still reads what it was judged on.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as JsonColumn};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, PackRow, REQUIREMENT_IS_SECTION, WriteBinding, applicability, catalogue,
    format::{EDITION_MAX, IDENTIFIER_MAX, RequirementDetails, ValidPack, slug},
    gaps::CONTROL_SNAPSHOT,
    levels,
    packs::{self, PackResponse},
    recorded_pack,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    config::DueSoonWindow,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    program_activity::{ProgramRecord, program_record},
    validation::positive_id,
};

/// What became of a requirement between two editions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EditionChange {
    /// The same number, words and place. Its controls move with it.
    Unchanged,
    /// The same number with other words or other details.
    Changed,
    /// The same words under another number or another section.
    Moved,
    /// A section in the later edition, where the requirements inside it take the controls. Also a
    /// section of the earlier one that still holds controls mapped before a release divided it.
    Divided,
    /// Only in the later edition.
    New,
    /// Only in the earlier edition.
    Removed,
}

#[derive(FromRow)]
struct Item {
    identifier: String,
    title: String,
    description: Option<String>,
    parent_identifier: Option<String>,
    details: Option<JsonColumn<RequirementDetails>>,
    section: bool,
}

/// Text as it is compared: line breaks and repeated spaces are how a file is laid out.
fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Item {
    fn words(&self) -> (String, String) {
        (
            words(&self.title),
            words(self.description.as_deref().unwrap_or_default()),
        )
    }

    fn says_the_same(&self, other: &Self) -> bool {
        let details = |item: &Self| {
            item.details
                .as_ref()
                .map(|details| details.0.clone())
                .unwrap_or_default()
        };
        self.words() == other.words() && details(self) == details(other)
    }
}

struct Difference<'a> {
    change: EditionChange,
    earlier: Option<&'a Item>,
    later: Option<&'a Item>,
}

/// Every requirement of the later edition in its order, then what only the earlier one has: its other
/// requirements, and its sections that still hold `controls`.
/// Words that stand once in each edition are followed to their new number before a number is taken
/// to mean the same requirement, as an edition may give an old number to something else.
fn compare<'a>(
    earlier: &'a [Item],
    later: &'a [Item],
    controls: &BTreeMap<String, Vec<MappedControl>>,
) -> Vec<Difference<'a>> {
    fn requirements(items: &[Item]) -> impl Iterator<Item = &Item> {
        items.iter().filter(|item| !item.section)
    }
    let before: HashMap<&str, &Item> = requirements(earlier)
        .map(|item| (item.identifier.as_str(), item))
        .collect();
    // The earlier requirement each later one continues, by the later one's identifier.
    let mut continues: HashMap<&str, (EditionChange, &Item)> = HashMap::new();
    let mut taken: HashSet<&str> = HashSet::new();
    for item in requirements(later) {
        if let Some(old) = before
            .get(item.identifier.as_str())
            .copied()
            .filter(|old| old.says_the_same(item))
        {
            let change = if old.parent_identifier == item.parent_identifier {
                EditionChange::Unchanged
            } else {
                EditionChange::Moved
            };
            continues.insert(&item.identifier, (change, old));
            taken.insert(&old.identifier);
        }
    }
    let mut by_words: HashMap<(String, String), [Vec<&Item>; 2]> = HashMap::new();
    for item in requirements(earlier).filter(|item| !taken.contains(item.identifier.as_str())) {
        by_words.entry(item.words()).or_default()[0].push(item);
    }
    for item in requirements(later).filter(|item| !continues.contains_key(item.identifier.as_str()))
    {
        by_words.entry(item.words()).or_default()[1].push(item);
    }
    for [old, new] in by_words.values() {
        // The same number with the same words differs only in its details, which is a change.
        if let ([old], [new]) = (old.as_slice(), new.as_slice())
            && old.identifier != new.identifier
        {
            continues.insert(&new.identifier, (EditionChange::Moved, old));
            taken.insert(&old.identifier);
        }
    }
    let mut differences = Vec::new();
    for item in requirements(later) {
        let identifier = item.identifier.as_str();
        let (change, old) = match continues.get(identifier) {
            Some((change, old)) => (*change, Some(*old)),
            None => match before.get(identifier) {
                Some(old) if taken.insert(&old.identifier) => (EditionChange::Changed, Some(*old)),
                _ => (EditionChange::New, None),
            },
        };
        differences.push(Difference {
            change,
            earlier: old,
            later: Some(item),
        });
    }
    let sections: HashSet<&str> = later
        .iter()
        .filter(|item| item.section)
        .map(|item| item.identifier.as_str())
        .collect();
    differences.extend(
        earlier
            .iter()
            .filter(|item| {
                if item.section {
                    controls.contains_key(&item.identifier)
                } else {
                    !taken.contains(item.identifier.as_str())
                }
            })
            .map(|item| Difference {
                change: if sections.contains(item.identifier.as_str()) {
                    EditionChange::Divided
                } else {
                    EditionChange::Removed
                },
                earlier: Some(item),
                later: None,
            }),
    );
    differences
}

async fn recorded_items(
    connection: &mut PgConnection,
    member: &Member,
    pack_id: i64,
) -> Result<Vec<Item>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.identifier, r.title, r.description, r.parent_identifier, r.details,
                {REQUIREMENT_IS_SECTION} AS section
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 ORDER BY r.position"
    )))
    .bind(&member.workspace_id)
    .bind(pack_id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

fn shipped_items(pack: &ValidPack) -> Vec<Item> {
    let mappable = pack.mappable();
    pack.file
        .requirements
        .iter()
        .map(|entry| Item {
            identifier: entry.identifier.clone(),
            title: entry.title.clone(),
            description: entry.description.clone(),
            parent_identifier: entry.parent.clone(),
            details: Some(JsonColumn(entry.details.clone())),
            section: !mappable.contains(entry.identifier.as_str()),
        })
        .collect()
}

#[derive(FromRow)]
struct MappedControl {
    requirement: String,
    id: i64,
    title: String,
}

/// The controls in use that the edition's requirements are mapped to, by requirement.
async fn mapped_controls(
    connection: &mut PgConnection,
    member: &Member,
    pack_id: i64,
) -> Result<BTreeMap<String, Vec<MappedControl>>, AppError> {
    let rows = sqlx::query_as::<_, MappedControl>(sqlx::AssertSqlSafe(format!(
        "SELECT r.identifier AS requirement, c.id, COALESCE(latest.definition->>'title', c.title) AS title
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         {CONTROL_SNAPSHOT}
         WHERE m.workspace_id = $1 AND r.pack_id = $2 AND m.unmapped_at IS NULL AND c.retired_at IS NULL
         ORDER BY c.id"
    )))
    .bind(&member.workspace_id)
    .bind(pack_id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    let mut controls: BTreeMap<String, Vec<MappedControl>> = BTreeMap::new();
    for row in rows {
        controls
            .entry(row.requirement.clone())
            .or_default()
            .push(row);
    }
    Ok(controls)
}

/// The path of another edition of the same framework.
fn earlier_path(path: &PackPath, edition: &str) -> Result<PackPath, AppError> {
    if edition == path.edition || !slug(edition, EDITION_MAX) {
        return Err(invalid());
    }
    Ok(PackPath {
        origin: path.origin,
        framework: path.framework.clone(),
        edition: edition.to_owned(),
    })
}

/// An edition can only be moved from and to while nothing replaced it.
fn require_current(pack: &PackRow) -> Result<(), AppError> {
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }
    Ok(())
}

/// A workspace moves to an edition the product ships now, or to a custom edition it recorded after
/// the earlier one: the framework editor continues the custom edition that was recorded last.
fn require_later(
    path: &PackPath,
    earlier: &PackRow,
    later: Option<&PackRow>,
) -> Result<(), AppError> {
    require_current(earlier)?;
    match (path.origin, later) {
        (Origin::Shipped, later) => {
            catalogue::find(&path.framework, &path.edition).ok_or_else(not_found)?;
            later.map_or(Ok(()), require_current)
        }
        (Origin::Custom, Some(later)) if later.id < earlier.id => Err(invalid()),
        (Origin::Custom, Some(later)) => require_current(later),
        (Origin::Custom, None) => Err(not_found()),
    }
}

/// The edition a workspace can move to from an edition nothing replaced: the last one the catalogue
/// lists for a shipped framework, or the custom edition recorded last.
pub(super) async fn later_edition(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    pack_id: i64,
) -> Result<Option<String>, AppError> {
    if path.origin == Origin::Custom {
        return sqlx::query_scalar(
            "SELECT edition FROM framework_packs
             WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND id > $3 AND NOT superseded
             ORDER BY id DESC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(&path.framework)
        .bind(pack_id)
        .fetch_optional(connection)
        .await
        .map_err(database_unavailable);
    }
    let Some(latest) = catalogue::all()
        .iter()
        .rfind(|pack| pack.framework() == path.framework)
        .filter(|pack| pack.edition() != path.edition)
    else {
        return Ok(None);
    };
    let latest = PackPath {
        origin: path.origin,
        framework: path.framework.clone(),
        edition: latest.edition().to_owned(),
    };
    let replaced = recorded_pack(connection, member, &latest, false)
        .await?
        .is_some_and(|pack| pack.superseded);
    Ok((!replaced).then_some(latest.edition))
}

/// The editions that the given one took the place of, the latest first: those a workspace moved to it
/// from, and the ones the framework editor continued in it.
pub(super) async fn earlier_editions(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    pack_id: i64,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT edition FROM framework_packs
         WHERE workspace_id = $1 AND origin = $2 AND framework = $3 AND superseded
           AND (moved_to_pack_id = $4 OR (moved_to_pack_id IS NULL AND id < $4))
         ORDER BY id DESC",
    )
    .bind(&member.workspace_id)
    .bind(path.origin)
    .bind(&path.framework)
    .bind(pack_id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// The edition in use now in place of the given one, following every move and every edition the
/// framework editor continued it in. `None` for an edition that nothing took the place of.
pub async fn edition_in_use(
    connection: &mut PgConnection,
    workspace_id: &str,
    origin: Origin,
    framework: &str,
    edition: &str,
) -> Result<Option<String>, AppError> {
    // The editor records no move: the next edition of the framework took the place of the one before.
    sqlx::query_scalar(
        "WITH RECURSIVE line AS (
             SELECT id, edition, superseded, moved_to_pack_id, false AS later FROM framework_packs
             WHERE workspace_id = $1 AND origin = $2 AND framework = $3 AND edition = $4
             UNION
             SELECT next.id, next.edition, next.superseded, next.moved_to_pack_id, true
             FROM line JOIN framework_packs next
               ON next.workspace_id = $1 AND next.id = COALESCE(line.moved_to_pack_id, (
                      SELECT min(after.id) FROM framework_packs after
                      WHERE after.workspace_id = $1 AND after.origin = $2 AND after.framework = $3
                        AND after.id > line.id))
             WHERE line.superseded)
         SELECT edition FROM line WHERE later AND NOT superseded",
    )
    .bind(workspace_id)
    .bind(origin)
    .bind(framework)
    .bind(edition)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

#[derive(Deserialize)]
pub struct ComparisonQuery {
    from: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EditionRequirement {
    identifier: String,
    title: String,
    #[schema(required = true)]
    description: Option<String>,
}

impl From<&Item> for EditionRequirement {
    fn from(item: &Item) -> Self {
        Self {
            identifier: item.identifier.clone(),
            title: item.title.clone(),
            description: item.description.clone(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub(crate) struct EditionControl {
    id: String,
    title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EditionDifference {
    change: EditionChange,
    /// The requirement in the earlier edition; null for a new one.
    #[schema(required = true)]
    earlier: Option<EditionRequirement>,
    /// The requirement in the later edition; null for a divided or removed one.
    #[schema(required = true)]
    later: Option<EditionRequirement>,
    /// Controls in use that are mapped to the earlier requirement.
    controls: Vec<EditionControl>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EditionComparison {
    access: Member,
    /// The later edition's requirements in its order, then what only the earlier one has.
    differences: Vec<EditionDifference>,
    /// The Trust Center states a status or a proof for the earlier edition, which the later one does not take over.
    stated_on_trust_center: bool,
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/comparison",
    operation_id = "compareFrameworkEditions",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "The later edition"),
        ("from" = String, Query, description = "The earlier edition, which this workspace recorded")
    ),
    responses(
        (status = 200, description = "What changed between the two editions and the controls mapped to the earlier one", body = EditionComparison),
        (status = 400, description = "Invalid edition, or the same edition twice", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "An edition is unavailable in this scope", body = ApiError),
        (status = 409, description = "One of the editions was already replaced", body = ApiError),
        (status = 500, description = "The editions could not be read", body = ApiError)
    )
)]
pub async fn comparison(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    query: Result<Query<ComparisonQuery>, QueryRejection>,
) -> Result<Json<EditionComparison>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Query(query) = query.map_err(|_| invalid())?;
    let from = earlier_path(&path, &query.from)?;
    let earlier = recorded_pack(&mut tx, &member, &from, false)
        .await?
        .ok_or_else(not_found)?;
    let recorded = recorded_pack(&mut tx, &member, &path, false).await?;
    require_later(&path, &earlier, recorded.as_ref())?;
    let later = match recorded {
        Some(pack) => recorded_items(&mut tx, &member, pack.id).await?,
        None => {
            shipped_items(catalogue::find(&path.framework, &path.edition).ok_or_else(not_found)?)
        }
    };
    let items = recorded_items(&mut tx, &member, earlier.id).await?;
    let mut controls = mapped_controls(&mut tx, &member, earlier.id).await?;
    let stated_on_trust_center = earlier.active
        && sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM trust_center_frameworks WHERE workspace_id = $1 AND pack_id = $2)",
        )
        .bind(&member.workspace_id)
        .bind(earlier.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let differences = compare(&items, &later, &controls)
        .into_iter()
        .map(|difference| EditionDifference {
            change: difference.change,
            controls: difference
                .earlier
                .and_then(|item| controls.remove(&item.identifier))
                .unwrap_or_default()
                .into_iter()
                .map(|control| EditionControl {
                    id: control.id.to_string(),
                    title: control.title,
                })
                .collect(),
            earlier: difference.earlier.map(Into::into),
            later: difference.later.map(Into::into),
        })
        .collect();
    Ok(Json(EditionComparison {
        access: member,
        differences,
        stated_on_trust_center,
    }))
}

/// Where the controls of one earlier requirement go.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EditionPlacement {
    /// The requirement in the earlier edition.
    earlier_identifier: String,
    /// The controls the decision was made about: those the comparison listed for the requirement.
    control_ids: Vec<String>,
    /// Requirements of the later edition its controls are mapped to; empty leaves them unmapped.
    later_identifiers: Vec<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MoveEdition {
    #[serde(flatten)]
    binding: WriteBinding,
    /// The earlier edition the workspace moves from.
    from: String,
    /// One decision for every earlier requirement that has controls and is not unchanged.
    placements: Vec<EditionPlacement>,
}

/// The requirements of the later edition that each control is mapped to, with whether somebody chose
/// that or the control only follows its unchanged requirement.
fn placed<'a>(
    differences: &'a [Difference<'a>],
    controls: &BTreeMap<String, Vec<MappedControl>>,
    placements: &'a [EditionPlacement],
) -> Result<BTreeMap<(&'a str, i64), bool>, AppError> {
    let requirements: HashSet<&str> = differences
        .iter()
        .filter_map(|difference| difference.later)
        .map(|item| item.identifier.as_str())
        .collect();
    let mut decided: HashMap<&str, (&[String], BTreeSet<i64>)> = HashMap::new();
    for placement in placements {
        let mut about = BTreeSet::new();
        for id in &placement.control_ids {
            if !about.insert(positive_id(id)?) {
                return Err(invalid());
            }
        }
        if placement.earlier_identifier.chars().count() > IDENTIFIER_MAX
            || placement
                .later_identifiers
                .iter()
                .any(|identifier| !requirements.contains(identifier.as_str()))
            || decided
                .insert(
                    &placement.earlier_identifier,
                    (&placement.later_identifiers, about),
                )
                .is_some()
        {
            return Err(invalid());
        }
    }
    let stale = || conflict(ErrorCode::StaleRevision);
    let mut pairs = BTreeMap::new();
    for difference in differences {
        let Some(earlier) = difference.earlier else {
            continue;
        };
        let Some(mapped) = controls.get(&earlier.identifier) else {
            continue;
        };
        if let (EditionChange::Unchanged, Some(later)) = (difference.change, difference.later) {
            for control in mapped {
                pairs
                    .entry((later.identifier.as_str(), control.id))
                    .or_insert(false);
            }
            continue;
        }
        // Nobody decided about a control that was mapped or unmapped since the comparison was read.
        let (targets, about) = decided
            .remove(earlier.identifier.as_str())
            .ok_or_else(stale)?;
        if !mapped.iter().map(|control| control.id).eq(about) {
            return Err(stale());
        }
        for target in targets {
            pairs.extend(
                mapped
                    .iter()
                    .map(|control| ((target.as_str(), control.id), true)),
            );
        }
    }
    // A decision about a requirement that has no controls now, or never needed one.
    if !decided.is_empty() {
        return Err(stale());
    }
    Ok(pairs)
}

#[utoipa::path(
    post, path = "/api/framework-packs/{origin}/{framework}/{edition}/move",
    operation_id = "moveToFrameworkEdition",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "The later edition")
    ),
    request_body = MoveEdition,
    responses(
        (status = 200, description = "The later edition is active with the controls mapped; the earlier one is read-only", body = PackResponse),
        (status = 400, description = "Invalid input, or a requirement the later edition does not have", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "An edition is unavailable in this scope", body = ApiError),
        (status = 409, description = "One of the editions was already replaced, request ID reused with other choices, or the mappings changed since the comparison was read", body = ApiError),
        (status = 500, description = "The move could not be recorded", body = ApiError)
    )
)]
pub async fn move_edition(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<MoveEdition>, JsonRejection>,
) -> Result<(StatusCode, Json<PackResponse>), AppError> {
    // The workspace lock also keeps an import or another move from replacing either edition.
    let (mut tx, member) = crate::access::guard_locking_workspace(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let window = window.map(|Extension(window)| window);
    let from = earlier_path(&path, &input.from)?;
    let request_id = &input.binding.request_id;
    let digest = sha256_hex(&serde_json::to_vec(&input).map_err(|_| invalid())?);
    let replay = sqlx::query_as::<_, (Origin, String, String, String)>(
        "SELECT p.origin, p.framework, later.edition, p.move_digest
         FROM framework_packs p
         JOIN framework_packs later ON (later.workspace_id, later.id) = (p.workspace_id, p.moved_to_pack_id)
         WHERE p.workspace_id = $1 AND p.moved_by_member_id = $2 AND p.move_request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some((origin, framework, later, recorded)) = replay {
        // The digest covers the edition the workspace moved from and every decision.
        if (origin, &framework, &later, &recorded)
            != (path.origin, &path.framework, &path.edition, &digest)
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return packs::finish(tx, member, &path, StatusCode::OK, window).await;
    }

    // Editions before controls, in the same order as the mapping routes.
    let earlier = recorded_pack(&mut tx, &member, &from, true)
        .await?
        .ok_or_else(not_found)?;
    let mut later = recorded_pack(&mut tx, &member, &path, true).await?;
    require_later(&path, &earlier, later.as_ref())?;
    if later.is_none() {
        let shipped = catalogue::find(&path.framework, &path.edition).ok_or_else(not_found)?;
        packs::insert_pack(
            &mut tx,
            &member,
            &path,
            shipped,
            &format!("move:{request_id}"),
        )
        .await?;
        later = recorded_pack(&mut tx, &member, &path, true).await?;
    }
    let later = later.ok_or_else(not_found)?;

    let earlier_items = recorded_items(&mut tx, &member, earlier.id).await?;
    let later_items = recorded_items(&mut tx, &member, later.id).await?;
    let controls = mapped_controls(&mut tx, &member, earlier.id).await?;
    let differences = compare(&earlier_items, &later_items, &controls);
    let pairs = placed(&differences, &controls, &input.placements)?;
    let (pairs, chosen): (Vec<(&str, i64)>, Vec<bool>) = pairs.into_iter().unzip();
    let (identifiers, ids): (Vec<&str>, Vec<i64>) = pairs.into_iter().unzip();
    let in_use = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM program_controls
         WHERE workspace_id = $1 AND id = ANY($2) AND retired_at IS NULL ORDER BY id FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if in_use.len() != ids.iter().collect::<BTreeSet<_>>().len() {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    // A mapping that somebody removed from the later edition before is opened again when a person
    // chose it now, as the mapping route does; a control that only follows its unchanged requirement
    // stays removed there. A mapping that is there already stays as it is.
    sqlx::query(
        "WITH mapped AS (
             INSERT INTO framework_requirement_mappings
                 (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
             SELECT $1, r.id, pair.control_id,
                    COALESCE((SELECT max(revision) FROM program_control_revisions
                              WHERE workspace_id = $1 AND control_id = pair.control_id), 1),
                    $3, 'move:' || r.id || ':' || pair.control_id
             FROM unnest($4::text[], $5::bigint[], $6::boolean[]) AS pair(identifier, control_id, chosen)
             JOIN framework_pack_requirements r
               ON r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = pair.identifier
             WHERE pair.chosen OR NOT EXISTS (
                 SELECT 1 FROM framework_requirement_mappings removed
                 WHERE (removed.workspace_id, removed.requirement_id, removed.control_id)
                       = ($1, r.id, pair.control_id) AND removed.unmapped_at IS NOT NULL)
             ON CONFLICT (workspace_id, requirement_id, control_id)
             DO UPDATE SET unmapped_at = NULL, unmapped_by_member_id = NULL
             WHERE framework_requirement_mappings.unmapped_at IS NOT NULL
             RETURNING control_id, control_revision)
         INSERT INTO access_events (workspace_id, member_id, kind, control_id, control_revision)
         SELECT $1, $3, 'framework_requirement_mapped', control_id, control_revision FROM mapped",
    )
    .bind(&member.workspace_id)
    .bind(later.id)
    .bind(&member.member_id)
    .bind(&identifiers)
    .bind(&ids)
    .bind(&chosen)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    // Like its controls, only an unchanged requirement keeps the decision that it does not apply. Any
    // other one counts until somebody decides about its new words.
    let unchanged: Vec<&str> = differences
        .iter()
        .filter(|difference| difference.change == EditionChange::Unchanged)
        .filter_map(|difference| difference.later)
        .map(|item| item.identifier.as_str())
        .collect();
    let workspace = &member.workspace_id;
    applicability::carry_over(&mut tx, workspace, earlier.id, later.id, Some(&unchanged)).await?;
    levels::carry_over(&mut tx, workspace, earlier.id, later.id).await?;
    if !later.active {
        packs::record_activation(
            &mut tx,
            &member,
            later.id,
            true,
            &format!("move:{request_id}"),
        )
        .await?;
    }
    let name = sqlx::query_scalar::<_, String>(
        "UPDATE framework_packs SET superseded = true, moved_to_pack_id = $3, moved_by_member_id = $4,
                moved_at = statement_timestamp(), move_request_id = $5, move_digest = $6
         WHERE workspace_id = $1 AND id = $2 RETURNING name",
    )
    .bind(&member.workspace_id)
    .bind(earlier.id)
    .bind(later.id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(&digest)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_input)?;
    program_record(
        &mut tx,
        &member,
        "framework_edition_moved",
        ProgramRecord::Framework {
            id: later.id.to_string(),
            display_name: &format!("{name} ({} → {})", from.edition, path.edition),
        },
    )
    .await?;
    packs::finish(tx, member, &path, StatusCode::OK, window).await
}
