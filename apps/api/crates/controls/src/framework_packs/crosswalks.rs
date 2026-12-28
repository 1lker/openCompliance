//! Crosswalks: the publishers' own mappings between shipped packs, such as NIST's from CSF 2.0
//! to SP 800-53 or ENISA's from NIS2 to ISO/IEC 27001. They are information only. A requirement
//! linked by a crosswalk never counts as met, mapped or tested on that account; the page lists
//! the linked requirements and the controls mapped to them, so a person can choose to map the
//! same controls.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::OnceLock;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{Origin, PackPath, active_pack, catalogue, control_tests::RequirementPath};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION},
    errors::{database_unavailable, not_found},
};

macro_rules! shipped_crosswalk {
    ($file:literal) => {
        (
            $file,
            include_str!(concat!("../../../../crosswalks/", $file)),
        )
    };
}

/// Every shipped crosswalk file, in the order its sources are listed.
const SHIPPED: [(&str, &str); 8] = [
    shipped_crosswalk!("nist-csf--nist-sp-800-53.json"),
    shipped_crosswalk!("nist-sp-800-53--iso-iec-27001.json"),
    shipped_crosswalk!("nist-sp-800-171--nist-sp-800-53.json"),
    shipped_crosswalk!("cmmc--nist-sp-800-171.json"),
    shipped_crosswalk!("hipaa-security-rule--nist-sp-800-53.json"),
    shipped_crosswalk!("eu-nis2--iso-iec-27001.json"),
    shipped_crosswalk!("eu-nis2--nist-csf.json"),
    shipped_crosswalk!("tr-big-rehberi--iso-iec-27001.json"),
];

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(super) struct PackRef {
    pub(super) framework: String,
    pub(super) edition: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    source: String,
    targets: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CrosswalkFile {
    format_version: u32,
    source: PackRef,
    target: PackRef,
    publisher: String,
    title: String,
    source_url: String,
    licence: String,
    note: String,
    mappings: Vec<Mapping>,
}

/// Where a crosswalk comes from, as its file states it.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CrosswalkSource {
    publisher: String,
    title: String,
    source_url: String,
    /// The licence or legal basis the publication is reused under, with its credit.
    licence: String,
    /// What the publisher says the mapping is and is not, and what this project left out.
    note: String,
}

/// One requirement linked to another by one or more crosswalks.
#[derive(Debug, PartialEq)]
struct Link {
    pack: PackRef,
    identifier: String,
    /// Indexes into [`SHIPPED`] of the crosswalks that link it.
    sources: Vec<usize>,
}

/// Reads and checks every shipped crosswalk against the shipped packs.
fn load() -> Result<Vec<CrosswalkFile>, String> {
    let mut files = Vec::new();
    for (name, text) in SHIPPED {
        let file: CrosswalkFile =
            serde_json::from_str(text).map_err(|error| format!("{name}: {error}"))?;
        if file.format_version != 1 {
            return Err(format!("{name}: unsupported format version"));
        }
        for (side, pack_ref) in [("source", &file.source), ("target", &file.target)] {
            if catalogue::find(&pack_ref.framework, &pack_ref.edition).is_none() {
                return Err(format!("{name}: the {side} pack is not shipped"));
            }
        }
        let source = catalogue::find(&file.source.framework, &file.source.edition)
            .map(|pack| pack.mappable())
            .unwrap_or_default();
        // A publisher may link to a whole clause, which this project ships as a section.
        let target: HashSet<&str> = catalogue::find(&file.target.framework, &file.target.edition)
            .map(|pack| {
                pack.file
                    .requirements
                    .iter()
                    .map(|requirement| requirement.identifier.as_str())
                    .collect()
            })
            .unwrap_or_default();
        let mut seen = HashSet::new();
        for mapping in &file.mappings {
            if !source.contains(mapping.source.as_str()) || !seen.insert(&mapping.source) {
                return Err(format!(
                    "{name}: source {} is unknown or repeated",
                    mapping.source
                ));
            }
            let mut targets = HashSet::new();
            if mapping.targets.is_empty()
                || mapping
                    .targets
                    .iter()
                    .any(|id| !target.contains(id.as_str()) || !targets.insert(id))
            {
                return Err(format!(
                    "{name}: a target of {} is unknown or repeated",
                    mapping.source
                ));
            }
        }
        if [
            &file.publisher,
            &file.title,
            &file.source_url,
            &file.licence,
            &file.note,
        ]
        .iter()
        .any(|text| text.trim().is_empty())
            || !file.source_url.starts_with("https://")
        {
            return Err(format!("{name}: a source field is empty"));
        }
        files.push(file);
    }
    Ok(files)
}

fn shipped() -> &'static Result<Vec<CrosswalkFile>, String> {
    static FILES: OnceLock<Result<Vec<CrosswalkFile>, String>> = OnceLock::new();
    FILES.get_or_init(load)
}

/// Stops the API at startup when a shipped crosswalk names a pack or requirement that is not
/// shipped.
pub fn require_valid() -> io::Result<()> {
    match shipped() {
        Ok(_) => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "The shipped crosswalks failed validation: {error}"
        ))),
    }
}

/// The requirements the crosswalks link to `identifier` of `framework`/`edition`, in either
/// direction, in shipped pack order and then each pack's own order.
fn links(files: &[CrosswalkFile], framework: &str, edition: &str, identifier: &str) -> Vec<Link> {
    let mut found: BTreeMap<(PackRef, String), Vec<usize>> = BTreeMap::new();
    let mut add = |pack: &PackRef, id: &str, index: usize| {
        let sources = found.entry((pack.clone(), id.to_owned())).or_default();
        if !sources.contains(&index) {
            sources.push(index);
        }
    };
    for (index, file) in files.iter().enumerate() {
        let is = |pack: &PackRef| pack.framework == framework && pack.edition == edition;
        for mapping in &file.mappings {
            if is(&file.source) && mapping.source == identifier {
                for target in &mapping.targets {
                    add(&file.target, target, index);
                }
            }
            if is(&file.target) && mapping.targets.iter().any(|id| id == identifier) {
                add(&file.source, &mapping.source, index);
            }
        }
    }
    let position = |pack: &PackRef, id: &str| {
        let packs = catalogue::all();
        let pack_index = packs
            .iter()
            .position(|shipped| {
                shipped.file.framework == pack.framework && shipped.file.edition == pack.edition
            })
            .unwrap_or(usize::MAX);
        let requirement_index = packs
            .get(pack_index)
            .and_then(|shipped| {
                shipped
                    .file
                    .requirements
                    .iter()
                    .position(|r| r.identifier == id)
            })
            .unwrap_or(usize::MAX);
        (pack_index, requirement_index)
    };
    let mut links: Vec<Link> = found
        .into_iter()
        .map(|((pack, identifier), sources)| Link {
            pack,
            identifier,
            sources,
        })
        .collect();
    links.sort_by_key(|link| position(&link.pack, &link.identifier));
    links
}

/// One requirement of a pack that a crosswalk links to a requirement of another.
pub(super) struct TargetLink<'a> {
    /// The requirement of the pack asked for.
    pub(super) target: &'a str,
    /// The other pack and its requirement.
    pub(super) pack: &'a PackRef,
    pub(super) identifier: &'a str,
    /// The other requirement is a section, which stands for the requirements inside it.
    pub(super) section: bool,
    pub(super) publisher: &'a str,
}

/// Every link the shipped crosswalks hold to the requirements of `pack`, in either direction.
pub(super) fn links_to(pack: &PackRef) -> Result<Vec<TargetLink<'static>>, AppError> {
    let files = shipped()
        .as_ref()
        .map_err(|_| database_unavailable(sqlx::Error::RowNotFound))?;
    let mut links = Vec::new();
    for file in files {
        let other = if file.source == *pack {
            &file.target
        } else if file.target == *pack {
            &file.source
        } else {
            continue;
        };
        let mappable = catalogue::find(&other.framework, &other.edition)
            .map(|shipped| shipped.mappable())
            .unwrap_or_default();
        for mapping in &file.mappings {
            for target in &mapping.targets {
                let (own, linked) = if file.source == *pack {
                    (&mapping.source, target)
                } else {
                    (target, &mapping.source)
                };
                links.push(TargetLink {
                    target: own,
                    pack: other,
                    identifier: linked,
                    section: !mappable.contains(linked.as_str()),
                    publisher: &file.publisher,
                });
            }
        }
    }
    Ok(links)
}

/// A control mapped to a linked requirement.
#[derive(Debug, FromRow, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrosswalkControl)]
pub(crate) struct LinkedControl {
    #[serde(skip)]
    framework: String,
    #[serde(skip)]
    edition: String,
    #[serde(skip)]
    identifier: String,
    control_id: String,
    title: String,
}

/// A requirement of another shipped pack that a publisher's crosswalk links to this one.
#[derive(Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CrosswalkRequirement)]
pub(crate) struct LinkedRequirement {
    framework: String,
    edition: String,
    /// The pack's name.
    name: String,
    identifier: String,
    title: String,
    /// Whether the pack is active in this workspace. Only an active pack's requirement can be
    /// opened, and only it has mapped controls.
    active: bool,
    /// Controls mapped to it in this workspace, in mapping order. They are not mapped to this
    /// requirement on that account.
    controls: Vec<LinkedControl>,
    /// Indexes into `sources` of the crosswalks that link it.
    sources: Vec<usize>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequirementCrosswalks {
    access: Member,
    /// Empty for a custom pack, and for a requirement no crosswalk names.
    linked: Vec<LinkedRequirement>,
    /// The crosswalks `linked` cites, in the order its indexes count.
    sources: Vec<CrosswalkSource>,
}

#[derive(FromRow)]
struct ActivePack {
    framework: String,
    edition: String,
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/crosswalks",
    operation_id = "listRequirementCrosswalks",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("identifier" = String, Path, description = "Requirement identifier")
    ),
    responses(
        (status = 200, description = "Requirements of other shipped packs that the publishers' crosswalks link to this one, for information only: none of them counts as met on that account", body = RequirementCrosswalks),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack or requirement unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "The crosswalks could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<RequirementPath>, PathRejection>,
) -> Result<Json<RequirementCrosswalks>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let (origin, framework, edition, identifier) = path.parts();
    if [framework, edition, identifier]
        .iter()
        .any(|part| part.contains('\0'))
    {
        return Err(not_found());
    }
    let pack = active_pack(
        &mut tx,
        &member,
        &PackPath {
            origin,
            framework: framework.to_owned(),
            edition: edition.to_owned(),
        },
        false,
    )
    .await?;
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM framework_pack_requirements req
                        WHERE req.workspace_id = $1 AND req.pack_id = $2 AND req.identifier = $3)",
    )
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(identifier)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if !known {
        return Err(not_found());
    }
    let files = shipped()
        .as_ref()
        .map_err(|_| database_unavailable(sqlx::Error::RowNotFound))?;
    let links = if origin == Origin::Shipped {
        links(files, framework, edition, identifier)
    } else {
        Vec::new()
    };
    let mut active = HashSet::new();
    let mut controls: Vec<LinkedControl> = Vec::new();
    if !links.is_empty() {
        let packs: Vec<ActivePack> = sqlx::query_as(
            "SELECT p.framework, p.edition
             FROM framework_packs p
             JOIN LATERAL (
                 SELECT a.active FROM framework_pack_activations a
                 WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                 ORDER BY a.id DESC LIMIT 1
             ) activation ON activation.active
             WHERE p.workspace_id = $1 AND p.origin = 'shipped' AND NOT p.superseded",
        )
        .bind(&member.workspace_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        active = packs
            .into_iter()
            .map(|pack| (pack.framework, pack.edition))
            .collect();
        let wanted: Vec<&Link> = links
            .iter()
            .filter(|link| {
                active.contains(&(link.pack.framework.clone(), link.pack.edition.clone()))
            })
            .collect();
        if !wanted.is_empty() {
            let frameworks: Vec<&str> = wanted.iter().map(|l| l.pack.framework.as_str()).collect();
            let editions: Vec<&str> = wanted.iter().map(|l| l.pack.edition.as_str()).collect();
            let identifiers: Vec<&str> = wanted.iter().map(|l| l.identifier.as_str()).collect();
            // A link to a section stands for the requirements inside it, which hold the controls.
            let sections: Vec<bool> = wanted
                .iter()
                .map(|link| {
                    catalogue::find(&link.pack.framework, &link.pack.edition)
                        .is_some_and(|pack| !pack.mappable().contains(link.identifier.as_str()))
                })
                .collect();
            controls = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT p.framework, p.edition, wanted.identifier, c.id::text AS control_id,
                        COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title
                 FROM framework_requirement_mappings m
                 JOIN framework_pack_requirements req
                   ON (req.workspace_id, req.id) = (m.workspace_id, m.requirement_id)
                 JOIN framework_packs p ON (p.workspace_id, p.id) = (req.workspace_id, req.pack_id)
                 JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
                 JOIN UNNEST($2::text[], $3::text[], $4::text[], $5::boolean[])
                          AS wanted(framework, edition, identifier, section)
                   ON (wanted.framework, wanted.edition) = (p.framework, p.edition)
                  AND (req.identifier = wanted.identifier
                       OR (wanted.section AND starts_with(req.identifier, wanted.identifier || '.')))
                 {LATEST_CONTROL_REVISION}
                 WHERE m.workspace_id = $1 AND p.origin = 'shipped'
                   AND m.unmapped_at IS NULL AND c.retired_at IS NULL
                 GROUP BY p.framework, p.edition, wanted.identifier, c.workspace_id, c.id,
                          latest.definition
                 ORDER BY min(m.id)"
            )))
            .bind(&member.workspace_id)
            .bind(&frameworks)
            .bind(&editions)
            .bind(&identifiers)
            .bind(&sections)
            .fetch_all(&mut *tx)
            .await
            .map_err(database_unavailable)?;
        }
    }
    tx.commit().await.map_err(database_unavailable)?;

    let mut cited: Vec<usize> = Vec::new();
    let mut linked = Vec::new();
    for link in links {
        let Some(shipped) = catalogue::find(&link.pack.framework, &link.pack.edition) else {
            continue;
        };
        let Some(requirement) = shipped
            .file
            .requirements
            .iter()
            .find(|requirement| requirement.identifier == link.identifier)
        else {
            continue;
        };
        let sources = link
            .sources
            .iter()
            .map(|index| match cited.iter().position(|seen| seen == index) {
                Some(position) => position,
                None => {
                    cited.push(*index);
                    cited.len() - 1
                }
            })
            .collect();
        let is_active = active.contains(&(link.pack.framework.clone(), link.pack.edition.clone()));
        let (mine, rest): (Vec<LinkedControl>, Vec<LinkedControl>) = std::mem::take(&mut controls)
            .into_iter()
            .partition(|control| {
                control.framework == link.pack.framework
                    && control.edition == link.pack.edition
                    && control.identifier == link.identifier
            });
        controls = rest;
        linked.push(LinkedRequirement {
            framework: link.pack.framework.clone(),
            edition: link.pack.edition.clone(),
            name: shipped.file.name.clone(),
            identifier: link.identifier.clone(),
            title: requirement.title.clone(),
            active: is_active,
            controls: mine,
            sources,
        });
    }
    let sources = cited
        .into_iter()
        .map(|index| {
            let file = &files[index];
            CrosswalkSource {
                publisher: file.publisher.clone(),
                title: file.title.clone(),
                source_url: file.source_url.clone(),
                licence: file.licence.clone(),
                note: file.note.clone(),
            }
        })
        .collect();
    Ok(Json(RequirementCrosswalks {
        access: member,
        linked,
        sources,
    }))
}
