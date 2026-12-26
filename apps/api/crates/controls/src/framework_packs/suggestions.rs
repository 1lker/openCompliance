//! The workspace's own controls that may answer requirements of a framework that have none, such as
//! those of a second framework. Each suggestion rests on a mapping this product ships and names it.
//! A suggestion counts for nothing until a person accepts it, which maps the control.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, PackRow, REQUIREMENT_IS_SECTION, WriteBinding, active_pack,
    applicability::REQUIREMENT_APPLIES,
    catalogue,
    crosswalks::{self, PackRef},
    gaps::record_mapping_event,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION,
        retirement::require_not_retired,
        revisions::{current_revision, require_control},
        starter_controls::{
            active_packs,
            library::{self, Library},
            map_requirements,
            updates::declined,
        },
    },
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    validation::positive_id,
};

/// The most suggestions one request decides.
const DECISIONS_MAX: usize = 300;

/// The mapping a suggestion rests on, the strongest first.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SuggestionBasis {
    /// The control was adopted from a starter control that answers the requirement.
    StarterControl,
    /// A publisher maps the requirement to one the control is mapped to.
    Crosswalk,
    /// At least half of the starter controls for the requirements the control is mapped to answer
    /// this one too.
    SharedStarterControls,
}

/// Why a control is suggested.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SuggestionReason {
    basis: SuggestionBasis,
    /// The active framework the control is already mapped in; absent for `starter_control`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    framework: Option<String>,
    /// That framework's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    framework_name: Option<String>,
    /// The requirements of that framework it is mapped to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    identifiers: Vec<String>,
    /// Who published the mapping, for `crosswalk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    /// For `shared_starter_controls`: the starter controls for `identifiers` that answer this requirement too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    matching: Option<usize>,
    /// For `shared_starter_controls`: all starter controls for `identifiers` that name this framework.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    total: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ControlSuggestion {
    #[serde(skip)]
    requirement_id: i64,
    #[serde(skip)]
    control_row_id: i64,
    requirement_identifier: String,
    requirement_title: String,
    control_id: String,
    control_title: String,
    reason: SuggestionReason,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ControlSuggestions {
    access: Member,
    /// In requirement order, the strongest basis first within one requirement.
    suggestions: Vec<ControlSuggestion>,
    /// Requirements without a control.
    without_control: usize,
    /// Those among them that no shipped mapping links to a control of this workspace, or whose
    /// suggestions were all dismissed.
    without_suggestion: usize,
    /// Whether the workspace has a control to compare: one adopted from the starter library or
    /// mapped in another active shipped framework.
    compared: bool,
}

#[derive(FromRow)]
struct OpenRequirement {
    id: i64,
    identifier: String,
    title: String,
}

/// A control the suggestions can use, with every shipped mapping it has outside the framework read.
struct Candidate {
    id: i64,
    title: String,
    /// The starter control it was adopted from.
    entry: Option<String>,
    mapped: BTreeMap<PackRef, BTreeSet<String>>,
}

/// The reasons to suggest `candidate` for requirements of `target`, the strongest one for each.
fn reasons(
    candidate: &Candidate,
    target: &PackRef,
    library: &Library,
    links: &[crosswalks::TargetLink<'_>],
) -> HashMap<String, SuggestionReason> {
    let mut found: HashMap<String, SuggestionReason> = HashMap::new();
    let mut add = |identifier: &str, reason: SuggestionReason| {
        match found.get(identifier) {
            Some(known) if known.basis <= reason.basis => {}
            _ => {
                found.insert(identifier.to_owned(), reason);
            }
        };
    };
    let adopted = candidate.entry.as_deref().and_then(|id| library.entry(id));
    if let Some(entry) = adopted {
        for code in entry.codes(&target.framework, &target.edition) {
            add(
                code,
                SuggestionReason {
                    basis: SuggestionBasis::StarterControl,
                    framework: None,
                    framework_name: None,
                    identifiers: Vec::new(),
                    publisher: None,
                    matching: None,
                    total: None,
                },
            );
        }
    }
    let name = |pack: &PackRef| {
        catalogue::find(&pack.framework, &pack.edition).map(|shipped| shipped.file.name.clone())
    };
    // One crosswalk can link a requirement to several the control is mapped to: they are one reason.
    let mut linked: BTreeMap<(&str, &PackRef, &str), BTreeSet<&String>> = BTreeMap::new();
    for link in links {
        let Some(codes) = candidate.mapped.get(link.pack) else {
            continue;
        };
        let inside = codes.iter().filter(|code| {
            code.as_str() == link.identifier
                || (link.section
                    && code
                        .strip_prefix(link.identifier)
                        .is_some_and(|rest| rest.starts_with('.')))
        });
        for code in inside {
            linked
                .entry((link.target, link.pack, link.publisher))
                .or_default()
                .insert(code);
        }
    }
    for ((identifier, pack, publisher), codes) in linked {
        add(
            identifier,
            SuggestionReason {
                basis: SuggestionBasis::Crosswalk,
                framework: Some(pack.framework.clone()),
                framework_name: name(pack),
                identifiers: codes.into_iter().cloned().collect(),
                publisher: Some(publisher.to_owned()),
                matching: None,
                total: None,
            },
        );
    }
    // What an adopted control answers is known from its own starter control.
    if adopted.is_some() {
        return found;
    }
    for (pack, codes) in &candidate.mapped {
        // The starter controls that name the target too, by the requirements of `pack` they answer.
        let mut groups: BTreeMap<BTreeSet<&String>, Vec<&library::LibraryEntry>> = BTreeMap::new();
        for entry in &library.entries {
            let own: BTreeSet<&String> =
                entry.codes(&pack.framework, &pack.edition).iter().collect();
            if !own.is_empty()
                && own.iter().all(|code| codes.contains(*code))
                && !entry.codes(&target.framework, &target.edition).is_empty()
            {
                groups.entry(own).or_default().push(entry);
            }
        }
        for (own, entries) in &groups {
            // A starter control that shares more of the control's requirements describes it better.
            if groups
                .keys()
                .any(|other| other.len() > own.len() && other.is_superset(own))
            {
                continue;
            }
            let mut matching: BTreeMap<&String, usize> = BTreeMap::new();
            for entry in entries {
                for code in entry.codes(&target.framework, &target.edition) {
                    *matching.entry(code).or_default() += 1;
                }
            }
            for (code, count) in matching {
                if count * 2 >= entries.len() {
                    add(
                        code,
                        SuggestionReason {
                            basis: SuggestionBasis::SharedStarterControls,
                            framework: Some(pack.framework.clone()),
                            framework_name: name(pack),
                            identifiers: own.iter().map(|code| (*code).clone()).collect(),
                            publisher: None,
                            matching: Some(count),
                            total: Some(entries.len()),
                        },
                    );
                }
            }
        }
    }
    found
}

/// Applicable controls adopted from the starter library or mapped in another active shipped pack.
async fn candidates(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
) -> Result<Vec<Candidate>, AppError> {
    #[derive(FromRow)]
    struct Row {
        id: i64,
        title: String,
        entry: Option<String>,
        framework: Option<String>,
        edition: Option<String>,
        identifier: Option<String>,
    }
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "WITH elsewhere AS (
             SELECT m.control_id, p.framework, p.edition, r.identifier
             FROM framework_packs p
             JOIN LATERAL (
                 SELECT a.active FROM framework_pack_activations a
                 WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                 ORDER BY a.id DESC LIMIT 1
             ) activation ON activation.active
             JOIN framework_pack_requirements r ON (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
             JOIN framework_requirement_mappings m ON (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
             WHERE p.workspace_id = $1 AND p.id <> $2 AND p.origin = 'shipped' AND NOT p.superseded
               AND m.unmapped_at IS NULL
         ), adopted AS (
             SELECT DISTINCT ON (control_id) control_id, library_entry_id
             FROM control_adoption_entries
             WHERE workspace_id = $1 AND control_id IS NOT NULL AND library_entry_id IS NOT NULL
             ORDER BY control_id, id DESC
         )
         SELECT c.id, current.definition->>'title' AS title, adopted.library_entry_id AS entry,
                elsewhere.framework, elsewhere.edition, elsewhere.identifier
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition) current
         LEFT JOIN adopted ON adopted.control_id = c.id
         LEFT JOIN elsewhere ON elsewhere.control_id = c.id
         WHERE c.workspace_id = $1 AND c.retired_at IS NULL
           AND current.definition->>'applicability' <> 'excluded'
           AND (adopted.control_id IS NOT NULL OR elsewhere.control_id IS NOT NULL)
         ORDER BY c.id"
    )))
    .bind(&member.workspace_id)
    .bind(pack)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    let mut candidates: Vec<Candidate> = Vec::new();
    for row in rows {
        if candidates.last().is_none_or(|last| last.id != row.id) {
            candidates.push(Candidate {
                id: row.id,
                title: row.title,
                entry: row.entry,
                mapped: BTreeMap::new(),
            });
        }
        if let (Some(candidate), Some(framework), Some(edition), Some(identifier)) = (
            candidates.last_mut(),
            row.framework,
            row.edition,
            row.identifier,
        ) {
            candidate
                .mapped
                .entry(PackRef { framework, edition })
                .or_default()
                .insert(identifier);
        }
    }
    Ok(candidates)
}

/// Pairs of requirement and control of one pack that a person already decided: a mapping somebody
/// removed and a suggestion somebody dismissed.
async fn settled(
    connection: &mut PgConnection,
    member: &Member,
    pack: i64,
) -> Result<HashSet<(i64, i64)>, AppError> {
    let rows = sqlx::query_as::<_, (i64, i64)>(
        "SELECT m.requirement_id, m.control_id
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         WHERE m.workspace_id = $1 AND r.pack_id = $2
         UNION
         SELECT d.requirement_id, d.control_id
         FROM control_suggestion_decisions d
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (d.workspace_id, d.requirement_id)
         WHERE d.workspace_id = $1 AND r.pack_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(pack)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(rows.into_iter().collect())
}

struct Computed {
    suggestions: Vec<ControlSuggestion>,
    without_control: usize,
    without_suggestion: usize,
    compared: bool,
}

async fn compute(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    pack: &PackRow,
) -> Result<Computed, AppError> {
    let open = sqlx::query_as::<_, OpenRequirement>(sqlx::AssertSqlSafe(format!(
        "SELECT r.id, r.identifier, r.title
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND NOT {REQUIREMENT_IS_SECTION}
           AND {REQUIREMENT_APPLIES}
           AND NOT EXISTS (
               SELECT 1 FROM framework_requirement_mappings m
               JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
               WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                 AND m.unmapped_at IS NULL AND c.retired_at IS NULL)
         ORDER BY r.position"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let mut computed = Computed {
        suggestions: Vec::new(),
        without_control: open.len(),
        without_suggestion: open.len(),
        compared: false,
    };
    // No shipped mapping names a custom framework.
    if open.is_empty() || pack.superseded || path.origin != Origin::Shipped {
        return Ok(computed);
    }
    let candidates = candidates(connection, member, pack.id).await?;
    computed.compared = !candidates.is_empty();
    let settled = settled(connection, member, pack.id).await?;
    let ids: Vec<i64> = candidates.iter().map(|candidate| candidate.id).collect();
    let declined = declined(connection, member, &ids).await?;
    let target = PackRef {
        framework: path.framework.clone(),
        edition: path.edition.clone(),
    };
    let library = library::shipped()?;
    let links = crosswalks::links_to(&target)?;
    let mut by_requirement: HashMap<String, Vec<(&Candidate, SuggestionReason)>> = HashMap::new();
    for candidate in &candidates {
        for (identifier, reason) in reasons(candidate, &target, library, &links) {
            let is_declined = declined.get(&candidate.id).is_some_and(|requirements| {
                requirements.iter().any(|requirement| {
                    requirement.names(&target.framework, &target.edition, &identifier)
                })
            });
            if !is_declined {
                by_requirement
                    .entry(identifier)
                    .or_default()
                    .push((candidate, reason));
            }
        }
    }
    for requirement in open {
        let mut fitting = by_requirement
            .remove(&requirement.identifier)
            .unwrap_or_default();
        fitting.retain(|(candidate, _)| !settled.contains(&(requirement.id, candidate.id)));
        fitting.sort_by_key(|(candidate, reason)| (reason.basis, candidate.id));
        if !fitting.is_empty() {
            computed.without_suggestion -= 1;
        }
        for (candidate, reason) in fitting {
            computed.suggestions.push(ControlSuggestion {
                requirement_id: requirement.id,
                control_row_id: candidate.id,
                requirement_identifier: requirement.identifier.clone(),
                requirement_title: requirement.title.clone(),
                control_id: candidate.id.to_string(),
                control_title: candidate.title.clone(),
                reason,
            });
        }
    }
    Ok(computed)
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/control-suggestions",
    operation_id = "listControlSuggestions",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    responses(
        (status = 200, description = "The workspace's own controls that shipped mappings link to requirements without a control. None of them counts for a requirement until it is accepted", body = ControlSuggestions),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "The suggestions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
) -> Result<Json<ControlSuggestions>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let pack = active_pack(&mut tx, &member, &path, false).await?;
    let computed = compute(&mut tx, &member, &path, &pack).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(ControlSuggestions {
        access: member,
        suggestions: computed.suggestions,
        without_control: computed.without_control,
        without_suggestion: computed.without_suggestion,
        compared: computed.compared,
    }))
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SuggestedPair {
    requirement_identifier: String,
    control_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DecideControlSuggestions {
    #[serde(flatten)]
    binding: WriteBinding,
    /// True maps each control to its requirement; false stops suggesting it there.
    accept: bool,
    /// Up to 300 suggestions, all decided or none.
    suggestions: Vec<SuggestedPair>,
}

#[derive(Serialize, ToSchema)]
pub struct ControlSuggestionsDecided {
    access: Member,
    /// How many suggestions the request decided.
    decided: usize,
}

#[utoipa::path(
    post, path = "/api/framework-packs/{origin}/{framework}/{edition}/control-suggestions",
    operation_id = "decideControlSuggestions",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    request_body = DecideControlSuggestions,
    responses(
        (status = 200, description = "The decision already recorded for this request ID", body = ControlSuggestionsDecided),
        (status = 201, description = "Every suggestion accepted and mapped at the control's current revision, or dismissed, with who decided and when", body = ControlSuggestionsDecided),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Pack or control unavailable in this scope", body = ApiError),
        (status = 409, description = "Pack inactive or replaced, one of them is no longer suggested, or request ID reused", body = ApiError),
        (status = 500, description = "The decision could not be recorded", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<DecideControlSuggestions>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlSuggestionsDecided>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    input.suggestions.sort();
    if input.suggestions.is_empty()
        || input.suggestions.len() > DECISIONS_MAX
        || input.suggestions.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(invalid());
    }
    let controls = input
        .suggestions
        .iter()
        .map(|pair| positive_id(&pair.control_id))
        .collect::<Result<BTreeSet<i64>, _>>()?;
    let pack = active_pack(&mut tx, &member, &path, true).await?;
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }

    let recorded = sqlx::query_as::<_, (i64, String, String, bool)>(
        "SELECT r.pack_id, r.identifier, d.control_id::text, d.accepted
         FROM control_suggestion_decisions d
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = (d.workspace_id, d.requirement_id)
         WHERE d.workspace_id = $1 AND d.decided_by_member_id = $2 AND d.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if !recorded.is_empty() {
        let is_same = recorded
            .iter()
            .all(|(id, _, _, accepted)| *id == pack.id && *accepted == input.accept);
        let mut pairs: Vec<SuggestedPair> = recorded
            .into_iter()
            .map(|(_, requirement_identifier, control_id, _)| SuggestedPair {
                requirement_identifier,
                control_id,
            })
            .collect();
        pairs.sort();
        if !is_same || pairs != input.suggestions {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(ControlSuggestionsDecided {
                access: member,
                decided: pairs.len(),
            }),
        ));
    }

    let mut revisions: HashMap<i64, i32> = HashMap::new();
    for control in controls {
        require_control(&mut tx, &member, control, true).await?;
        require_not_retired(&mut tx, &member, control).await?;
        revisions.insert(control, current_revision(&mut tx, &member, control).await?);
    }
    // Only what is suggested now can be decided: a colleague may have mapped or dismissed one since.
    let mut suggested: HashMap<SuggestedPair, ControlSuggestion> =
        compute(&mut tx, &member, &path, &pack)
            .await?
            .suggestions
            .into_iter()
            .map(|suggestion| {
                (
                    SuggestedPair {
                        requirement_identifier: suggestion.requirement_identifier.clone(),
                        control_id: suggestion.control_id.clone(),
                    },
                    suggestion,
                )
            })
            .collect();
    let mut codes: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for pair in &input.suggestions {
        let suggestion = suggested
            .remove(pair)
            .ok_or_else(|| conflict(ErrorCode::SuggestionAlreadyDecided))?;
        sqlx::query(
            "INSERT INTO control_suggestion_decisions
                (workspace_id, requirement_id, control_id, accepted, reason, decided_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&member.workspace_id)
        .bind(suggestion.requirement_id)
        .bind(suggestion.control_row_id)
        .bind(input.accept)
        .bind(DbJson(&suggestion.reason))
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        codes
            .entry(suggestion.control_row_id)
            .or_default()
            .push(suggestion.requirement_identifier);
    }
    if input.accept {
        let active = active_packs(&mut tx, &member).await?;
        let target = active
            .iter()
            .find(|active| active.id == pack.id)
            .ok_or_else(|| conflict(ErrorCode::PackInactive))?;
        for (control, codes) in &codes {
            let revision = revisions.get(control).copied().ok_or_else(not_found)?;
            let prefix = format!("suggestion:{}:{control}", input.binding.request_id);
            map_requirements(&mut tx, &member, *control, revision, target, codes, &prefix).await?;
        }
    }
    let event = if input.accept {
        "framework_requirement_mapped"
    } else {
        "control_suggestion_dismissed"
    };
    for (control, codes) in &codes {
        let revision = revisions.get(control).copied().ok_or_else(not_found)?;
        for _ in codes {
            record_mapping_event(&mut tx, &member, *control, revision, event).await?;
        }
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(ControlSuggestionsDecided {
            access: member,
            decided: input.suggestions.len(),
        }),
    ))
}
