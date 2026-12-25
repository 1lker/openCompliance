//! The starter risk library: common risks written in the project's own words, each naming the
//! starter controls that treat it. An operator adopts the ones that apply; each starts active, or
//! as a draft where nobody has looked at its rating yet, and links to the named controls already in the register.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io,
    sync::OnceLock,
};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    invalid, iso27001_soa, not_found,
    program_risks::{RiskLevel, RiskTreatment},
    revisions, starter_controls, text,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    errors,
    framework_packs::WriteBinding,
    limits,
};

/// The library file shipped with this build.
pub const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../starter-risks/library.json"
));
const FORMAT_VERSION: u32 = 1;
const ENTRY_ID_MAX: usize = 64;
/// The framework edition whose Annex A codes an adopted risk cites from its controls.
const ANNEX_A_PACK: (&str, &str) = ("iso-iec-27001", "2022");

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RiskCategory {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StarterRiskEntry {
    /// Stable across library versions.
    pub id: String,
    /// One of the library's category IDs.
    pub category: String,
    pub title: String,
    pub risk_statement: String,
    /// Suggested inherent likelihood, for the team to change.
    pub likelihood: RiskLevel,
    /// Suggested inherent impact, for the team to change.
    pub impact: RiskLevel,
    pub treatment: RiskTreatment,
    /// Starter control library entries that treat this risk.
    pub controls: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Library {
    format_version: u32,
    pub version: i32,
    name: String,
    note: String,
    categories: Vec<RiskCategory>,
    pub entries: Vec<StarterRiskEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Translations {
    categories: HashMap<String, String>,
    entries: HashMap<String, Translation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Translation {
    title: String,
    risk_statement: String,
    rationale: String,
}

// Only prose varies. Ratings, treatment strategies and control links have one source.
fn loaded() -> &'static Result<(Library, Library), Vec<String>> {
    static LIBRARY: OnceLock<Result<(Library, Library), Vec<String>>> = OnceLock::new();
    LIBRARY.get_or_init(|| {
        let english = parse(SHIPPED)?;
        let mut turkish = english.clone();
        let mut translations: Translations = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../starter-risks/tr.json"
        )))
        .map_err(|error| vec![format!("malformed Turkish risks: {error}")])?;
        for category in &mut turkish.categories {
            if let Some(name) = translations.categories.remove(&category.id) {
                category.name = name;
            }
        }
        for entry in &mut turkish.entries {
            if let Some(copy) = translations.entries.remove(&entry.id) {
                entry.title = copy.title;
                entry.risk_statement = copy.risk_statement;
                entry.treatment.rationale = copy.rationale;
            }
        }
        if !translations.categories.is_empty() || !translations.entries.is_empty() {
            return Err(vec!["unknown Turkish starter risk".to_owned()]);
        }
        let controls = starter_controls::library::shipped()
            .map_err(|_| vec!["the starter control library is invalid".to_owned()])?;
        Ok((english, validate(turkish, controls)?))
    })
}

/// Validates the shipped library before the server starts, so an invalid library stops startup.
pub fn require_valid() -> io::Result<&'static Library> {
    loaded().as_ref().map(|(en, _)| en).map_err(|problems| {
        io::Error::other(format!(
            "The shipped starter risk library failed validation: {}",
            problems.join("; ")
        ))
    })
}

/// The library shipped with this build.
fn shipped(headers: &HeaderMap) -> Result<&'static Library, AppError> {
    let (english, turkish) = loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped starter risk library failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })?;
    let language = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(['-', ',', ';']).next());
    Ok(
        if language.is_some_and(|code| code.eq_ignore_ascii_case("tr")) {
            turkish
        } else {
            english
        },
    )
}

fn parse(content: &str) -> Result<Library, Vec<String>> {
    let library: Library =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    let controls = starter_controls::library::parse(starter_controls::library::SHIPPED)
        .map_err(|_| vec!["the starter control library is invalid".to_owned()])?;
    validate(library, &controls)
}

/// Checks text limits, unique IDs, known categories and that every named control is an entry of
/// the starter control library.
fn validate(
    mut library: Library,
    controls: &starter_controls::library::Library,
) -> Result<Library, Vec<String>> {
    let mut problems = Vec::new();
    if library.format_version != FORMAT_VERSION {
        problems.push("unsupported format version".to_owned());
    }
    if library.version < 1 {
        problems.push("library version must be positive".to_owned());
    }
    let mut categories = HashSet::new();
    for category in &library.categories {
        if !id_shape(&category.id)
            || !categories.insert(category.id.clone())
            || text(&category.name, limits::TITLE_MAX).is_err()
        {
            problems.push(format!("{}: invalid or duplicate category", category.id));
        }
    }
    let mut ids = HashSet::new();
    for entry in &mut library.entries {
        let id = entry.id.clone();
        if !id_shape(&id) || !ids.insert(id.clone()) {
            problems.push(format!("{id}: invalid or duplicate id"));
        }
        if !categories.contains(&entry.category) {
            problems.push(format!("{id}: unknown category {}", entry.category));
        }
        for (value, maximum) in [
            (&mut entry.title, limits::TITLE_MAX),
            (&mut entry.risk_statement, limits::TEXT_MAX),
            (&mut entry.treatment.rationale, limits::TEXT_MAX),
        ] {
            match text(value, maximum) {
                Ok(normalized) => *value = normalized,
                Err(_) => problems.push(format!("{id}: invalid text")),
            }
        }
        let mut named = HashSet::new();
        if entry.controls.is_empty() {
            problems.push(format!("{id}: names no control"));
        }
        for control in &entry.controls {
            if controls.entry(control).is_none() || !named.insert(control.as_str()) {
                problems.push(format!("{id}: {control} is not a starter control"));
            }
        }
    }
    if problems.is_empty() {
        Ok(library)
    } else {
        Err(problems)
    }
}

fn id_shape(value: &str) -> bool {
    value.len() <= ENTRY_ID_MAX
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// The ISO/IEC 27001:2022 Annex A codes the entry's starter controls map to, sorted.
fn annex_a_codes(
    entry: &StarterRiskEntry,
    controls: &starter_controls::library::Library,
) -> Vec<String> {
    let codes: BTreeSet<&str> = entry
        .controls
        .iter()
        .filter_map(|id| controls.entry(id))
        .flat_map(|control| control.codes(ANNEX_A_PACK.0, ANNEX_A_PACK.1))
        .map(String::as_str)
        .filter(|code| iso27001_soa::is_valid_annex_a_code(code))
        .collect();
    codes.into_iter().map(str::to_owned).collect()
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StarterRiskControl {
    /// The starter control library entry.
    entry_id: String,
    title: String,
    /// The control adopted from that entry in this workspace; null when it is not in the register.
    #[schema(required = true)]
    control_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OfferedRisk {
    id: String,
    category: String,
    title: String,
    risk_statement: String,
    likelihood: RiskLevel,
    impact: RiskLevel,
    treatment: RiskTreatment,
    /// The starter controls that treat this risk, and whether each is in the register.
    controls: Vec<StarterRiskControl>,
    /// The risk adopted from this entry; null until adopted.
    #[schema(required = true)]
    risk_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StarterRiskLibrary {
    access: Member,
    version: i32,
    name: String,
    note: String,
    categories: Vec<RiskCategory>,
    entries: Vec<OfferedRisk>,
}

/// Adopted starter controls that are still in the register, by library entry ID.
/// With `lock`, the controls are held until the transaction ends, so none of them is retired
/// before an adoption links it.
async fn adopted_controls(
    connection: &mut PgConnection,
    member: &Member,
    lock: bool,
) -> Result<HashMap<String, i64>, AppError> {
    let lock = if lock { "FOR SHARE OF c" } else { "" };
    let rows = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(format!(
        "SELECT e.library_entry_id, e.control_id
         FROM control_adoption_entries e
         JOIN program_controls c ON (c.workspace_id, c.id) = (e.workspace_id, e.control_id)
         WHERE e.workspace_id = $1 AND e.library_entry_id IS NOT NULL AND c.retired_at IS NULL
         {lock}"
    )))
    .bind(&member.workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().collect())
}

/// Risks already adopted from the library, by library entry ID.
async fn adopted_risks(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<HashMap<String, i64>, AppError> {
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT library_entry_id, risk_id FROM starter_risk_adoption_entries WHERE workspace_id = $1",
    )
    .bind(&member.workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().collect())
}

fn offered_controls(
    entry: &StarterRiskEntry,
    controls: &starter_controls::library::Library,
    adopted: &HashMap<String, i64>,
) -> Vec<StarterRiskControl> {
    entry
        .controls
        .iter()
        .filter_map(|id| controls.entry(id))
        .map(|control| StarterRiskControl {
            entry_id: control.id.clone(),
            title: control.title.clone(),
            control_id: adopted.get(&control.id).map(i64::to_string),
        })
        .collect()
}

#[utoipa::path(
    get, path = "/api/starter-risks", operation_id = "listStarterRisks",
    responses(
        (status = 200, description = "The starter risk library with each entry's adoption state and the state of the controls it names in this workspace", body = StarterRiskLibrary),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Starter risks unavailable in this scope", body = ApiError),
        (status = 500, description = "The library could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<StarterRiskLibrary>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let library = shipped(&headers)?;
    let controls = starter_controls::library::shipped()?;
    let adopted = adopted_controls(&mut tx, &member, false).await?;
    let risks = adopted_risks(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let entries = library
        .entries
        .iter()
        .map(|entry| OfferedRisk {
            id: entry.id.clone(),
            category: entry.category.clone(),
            title: entry.title.clone(),
            risk_statement: entry.risk_statement.clone(),
            likelihood: entry.likelihood,
            impact: entry.impact,
            treatment: entry.treatment.clone(),
            controls: offered_controls(entry, controls, &adopted),
            risk_id: risks.get(&entry.id).map(i64::to_string),
        })
        .collect();
    Ok(Json(StarterRiskLibrary {
        access: member,
        version: library.version,
        name: library.name.clone(),
        note: library.note.clone(),
        categories: library.categories.clone(),
        entries,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdoptStarterRisks {
    #[serde(flatten)]
    binding: WriteBinding,
    /// The library version the operator was shown.
    library_version: i32,
    /// Entries to create active risks from; up to the whole library.
    entry_ids: Vec<String>,
    /// An operator who owns every created risk.
    owner_member_id: String,
    /// Whether the risks stay drafts until someone reassesses them, for a caller that adopts them before anyone has
    /// looked at the suggested ratings. Without it they start active.
    #[serde(default)]
    as_drafts: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdoptedRisk {
    entry_id: String,
    risk_id: String,
    title: String,
    /// Controls in the register linked to the new risk as treatment controls.
    linked_controls: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RiskAdoption {
    id: String,
    library_version: i32,
    owner_member_id: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
    created: Vec<AdoptedRisk>,
}

#[derive(Serialize, ToSchema)]
pub struct RiskAdoptionResponse {
    access: Member,
    adoption: RiskAdoption,
}

#[derive(FromRow)]
struct AdoptionRow {
    library_version: i32,
    owner_member_id: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct AdoptedRow {
    library_entry_id: String,
    risk_id: i64,
    title: String,
    linked_controls: i64,
}

async fn read(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<RiskAdoption, AppError> {
    let row = sqlx::query_as::<_, AdoptionRow>(
        "SELECT library_version, owner_member_id, recorded_by_member_id, recorded_at
         FROM starter_risk_adoptions WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let created = sqlx::query_as::<_, AdoptedRow>(
        "SELECT e.library_entry_id, e.risk_id, r.title,
                (SELECT count(*) FROM risk_treatment_controls link
                 WHERE (link.workspace_id, link.risk_id, link.risk_revision) = (e.workspace_id, e.risk_id, 1)
                   AND link.unlinked_at IS NULL
                ) AS linked_controls
         FROM starter_risk_adoption_entries e
         JOIN program_risks r ON (r.workspace_id, r.id) = (e.workspace_id, e.risk_id)
         WHERE e.workspace_id = $1 AND e.adoption_id = $2
         ORDER BY e.position",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|row| AdoptedRisk {
        entry_id: row.library_entry_id,
        risk_id: row.risk_id.to_string(),
        title: row.title,
        linked_controls: row.linked_controls,
    })
    .collect();
    Ok(RiskAdoption {
        id: id.to_string(),
        library_version: row.library_version,
        owner_member_id: row.owner_member_id,
        recorded_by_member_id: row.recorded_by_member_id,
        recorded_at: row.recorded_at,
        created,
    })
}

#[utoipa::path(
    post, path = "/api/starter-risks/adoptions", operation_id = "adoptStarterRisks",
    request_body = AdoptStarterRisks,
    responses(
        (status = 200, description = "The adoption already recorded for this request ID; nothing new was created", body = RiskAdoptionResponse),
        (status = 201, description = "Risks created at revision 1, active or as drafts, with the suggested assessment and treatment, each linked to the adopted controls its entry names", body = RiskAdoptionResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Starter risks or the owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Library changed since it was shown, an entry was already adopted, or request ID reused", body = ApiError),
        (status = 500, description = "The adoption could not be recorded", body = ApiError)
    )
)]
pub async fn adopt(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AdoptStarterRisks>, JsonRejection>,
) -> Result<(StatusCode, Json<RiskAdoptionResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    if !crate::valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let request_id = std::mem::take(&mut input.binding.request_id);
    let mut sorted_ids: Vec<&str> = input.entry_ids.iter().map(String::as_str).collect();
    sorted_ids.sort_unstable();
    if sorted_ids.is_empty() || sorted_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid());
    }
    let adopted = (input.library_version, &sorted_ids, &input.owner_member_id);
    // An active adoption keeps the digest it had before drafts could be asked for, so it still replays.
    let digest = if input.as_drafts {
        super::starter_controls::request_digest(&(adopted, "drafts"))
    } else {
        super::starter_controls::request_digest(&adopted)
    };
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    // A recorded request replays before anything is checked against the library, which may have
    // changed since.
    let recorded = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, request_digest FROM starter_risk_adoptions
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, recorded)) = recorded {
        if recorded != digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let adoption = read(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(RiskAdoptionResponse {
                access: member,
                adoption,
            }),
        ));
    }
    let library = shipped(&headers)?;
    // Created in library order, whatever order the request named them in.
    let mut entries: Vec<&StarterRiskEntry> = Vec::with_capacity(sorted_ids.len());
    for id in &sorted_ids {
        match library.entries.iter().find(|entry| entry.id == *id) {
            Some(entry) => entries.push(entry),
            None if input.library_version == library.version => return Err(invalid()),
            None => return Err(errors::conflict(ErrorCode::LibraryChanged)),
        }
    }
    entries.sort_by_key(|entry| {
        library
            .entries
            .iter()
            .position(|candidate| candidate.id == entry.id)
    });
    if input.library_version != library.version {
        return Err(errors::conflict(ErrorCode::LibraryChanged));
    }
    access::require_workspace_role(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        Role::Operator,
    )
    .await?;
    let already = adopted_risks(&mut tx, &member).await?;
    if entries.iter().any(|entry| already.contains_key(&entry.id)) {
        return Err(errors::conflict(ErrorCode::EntryUnavailable));
    }
    let controls = starter_controls::library::shipped()?;
    let adopted = adopted_controls(&mut tx, &member, true).await?;

    let adoption_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO starter_risk_adoptions
            (workspace_id, library_version, owner_member_id, request_digest, recorded_by_member_id, request_id, as_drafts)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(library.version)
    .bind(&input.owner_member_id)
    .bind(&digest)
    .bind(&member.member_id)
    .bind(&request_id)
    .bind(input.as_drafts)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    for (position, entry) in entries.iter().enumerate() {
        let risk_id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_risks (workspace_id,title,risk_statement,owner_member_id,active_owner_member_id,
                 likelihood,impact,treatment_strategy,treatment_rationale,annex_a_codes,created_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&entry.title)
        .bind(&entry.risk_statement)
        .bind(&input.owner_member_id)
        .bind(entry.likelihood)
        .bind(entry.impact)
        .bind(entry.treatment.strategy)
        .bind(&entry.treatment.rationale)
        .bind(annex_a_codes(entry, controls))
        .bind(&member.member_id)
        // The colon keeps this request ID out of the IDs a client may send when it creates a risk.
        .bind(format!("starter-risks:{adoption_id}:{position}"))
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        for control_entry in &entry.controls {
            let Some(&control_id) = adopted.get(control_entry) else {
                continue;
            };
            let control_revision =
                revisions::current_revision(&mut tx, &member, control_id).await?;
            sqlx::query(
                "INSERT INTO risk_treatment_controls
                    (workspace_id,risk_id,risk_revision,control_id,control_revision,linked_by_member_id)
                 VALUES ($1,$2,1,$3,$4,$5)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&member.workspace_id)
            .bind(risk_id)
            .bind(control_id)
            .bind(control_revision)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        sqlx::query(
            "INSERT INTO starter_risk_adoption_entries
                (workspace_id, adoption_id, position, library_entry_id, library_entry, risk_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&member.workspace_id)
        .bind(adoption_id)
        .bind(i32::try_from(position).map_err(|_| invalid())?)
        .bind(&entry.id)
        .bind(DbJson(*entry))
        .bind(risk_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    let adoption = read(&mut tx, &member, adoption_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(RiskAdoptionResponse {
            access: member,
            adoption,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_risk_naming_an_unknown_control_or_category_is_refused() {
        let controls = starter_controls::library::shipped().unwrap();
        let mut library: Library = serde_json::from_str(SHIPPED).unwrap();
        library.entries[0]
            .controls
            .push("no-such-control".to_owned());
        library.entries[1].category = "no-such-category".to_owned();
        let problems = validate(library, controls).unwrap_err();
        assert_eq!(problems.len(), 2, "{problems:?}");
    }
}
