//! Program responsibilities: who is accountable for each standing part of the security program
//! (running the program, information security, infrastructure, people operations, privacy).
//!
//! App roles set permissions; a responsibility says who answers for an area. Each workspace has
//! the five shipped responsibilities, each with an editable name and description and at most one
//! holder, a member of the workspace in any role. Every change is a new revision in
//! `program_responsibility_changes`, so the register keeps who held what and from when. A
//! responsibility that was never changed reads at revision 0 with its shipped name and
//! description and no holder.
//!
//! Starter controls carry a responsibility (`starter-controls/responsibilities.json`, one per
//! library entry). Adopting starter controls makes the holder of an entry's responsibility the new
//! control's owner when the holder may own controls; otherwise the owner the adoption names. A
//! control's evidence requests follow its owner. Moving a responsibility's open items to its new
//! holder is the member handover's work: [`open_items`] lists the items a member holds in a
//! responsibility, in the handover's terms.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::OnceLock,
};

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    CONTROL_OWNERS, current_control_definitions,
    evidence_requests::{PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION, pinned_request_fields},
    starter_controls::library,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    limits,
    people::{self, NamesPeople, PersonRef, person_json},
    valid_id,
    validation::text,
};

/// The responsibility of each starter library entry, shipped with this build.
pub const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../starter-controls/responsibilities.json"
));
const FORMAT_VERSION: u32 = 1;
/// The longest responsibility name.
const NAME_MAX: usize = 120;
/// The most history rows one read returns, newest first.
const HISTORY_MAX: i64 = 500;

/// A standing part of the security program someone is accountable for.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResponsibilityKey {
    /// Running the compliance program: scope, risk, audits, legal and regulatory duties.
    Program,
    /// Information security: access, identity, vulnerabilities, incidents, suppliers.
    InformationSecurity,
    /// Infrastructure: systems, networks, change, backups, continuity, physical security.
    Infrastructure,
    /// People operations: hiring, conduct, training, joiners and leavers.
    PeopleOperations,
    /// Privacy: personal data processing, data subject rights, transfers, breaches.
    Privacy,
}

impl ResponsibilityKey {
    pub const ALL: [Self; 5] = [
        Self::Program,
        Self::InformationSecurity,
        Self::Infrastructure,
        Self::PeopleOperations,
        Self::Privacy,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::InformationSecurity => "information_security",
            Self::Infrastructure => "infrastructure",
            Self::PeopleOperations => "people_operations",
            Self::Privacy => "privacy",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.as_str() == value)
    }

    const fn default_name(self) -> &'static str {
        match self {
            Self::Program => "Running the program",
            Self::InformationSecurity => "Information security",
            Self::Infrastructure => "Infrastructure",
            Self::PeopleOperations => "People operations",
            Self::Privacy => "Privacy",
        }
    }

    const fn default_description(self) -> &'static str {
        match self {
            Self::Program => {
                "Keeps the program running: scope, risk assessment, internal audits, legal and \
                 regulatory duties, and what leadership reviews."
            }
            Self::InformationSecurity => {
                "Answers for access and identity, security testing, vulnerabilities, incidents \
                 and supplier security."
            }
            Self::Infrastructure => {
                "Answers for systems and networks: change, configuration, encryption, logging, \
                 backups, continuity and physical security."
            }
            Self::PeopleOperations => {
                "Answers for people: background checks, confidentiality terms, conduct, awareness \
                 training, joiners and leavers."
            }
            Self::Privacy => {
                "Answers for personal data: records of processing, notices, data subject requests, \
                 impact assessments, transfers and breach notification."
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShippedMap {
    format_version: u32,
    #[allow(dead_code)]
    note: String,
    entries: BTreeMap<String, ResponsibilityKey>,
}

fn loaded() -> &'static Result<HashMap<String, ResponsibilityKey>, Vec<String>> {
    static LOADED: OnceLock<Result<HashMap<String, ResponsibilityKey>, Vec<String>>> =
        OnceLock::new();
    LOADED.get_or_init(|| {
        let ids = library::shipped()
            .map_err(|_| vec!["the starter control library failed validation".to_owned()])?
            .entries
            .iter()
            .map(|entry| entry.id.clone())
            .collect::<Vec<_>>();
        parse(SHIPPED, &ids)
    })
}

/// Parses the shipped map and checks that it names every library entry once and nothing else.
fn parse(
    content: &str,
    entry_ids: &[String],
) -> Result<HashMap<String, ResponsibilityKey>, Vec<String>> {
    let map: ShippedMap =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    let mut problems = Vec::new();
    if map.format_version != FORMAT_VERSION {
        problems.push(format!(
            "format version {} is not {FORMAT_VERSION}",
            map.format_version
        ));
    }
    for id in entry_ids {
        if !map.entries.contains_key(id) {
            problems.push(format!("entry {id} has no responsibility"));
        }
    }
    for id in map.entries.keys() {
        if !entry_ids.contains(id) {
            problems.push(format!("{id} is not a starter library entry"));
        }
    }
    if problems.is_empty() {
        Ok(map.entries.into_iter().collect())
    } else {
        Err(problems)
    }
}

/// Startup check: every starter library entry carries exactly one responsibility.
pub fn require_valid() -> io::Result<()> {
    match loaded() {
        Ok(_) => Ok(()),
        Err(problems) => Err(io::Error::other(format!(
            "The shipped starter control responsibilities failed validation: {}",
            problems.join("; ")
        ))),
    }
}

/// The responsibility a starter library entry carries.
pub fn of_entry(entry_id: &str) -> Option<ResponsibilityKey> {
    loaded().as_ref().ok()?.get(entry_id).copied()
}

/// The current holder of each responsibility that has one who still belongs to the workspace.
pub async fn holders(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashMap<ResponsibilityKey, String>, AppError> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT latest.responsibility, latest.holder_member_id
         FROM (
             SELECT DISTINCT ON (responsibility) responsibility, holder_member_id
             FROM program_responsibility_changes
             WHERE workspace_id = $1
             ORDER BY responsibility, revision DESC
         ) latest
         JOIN workspace_members member
           ON (member.workspace_id, member.member_id) = ($1, latest.holder_member_id)",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .filter_map(|(key, holder)| Some((ResponsibilityKey::parse(&key)?, holder)))
        .collect())
}

/// The owner a control adopted from `entry_id` gets: the holder of the entry's responsibility
/// when the holder may own controls, otherwise `fallback`.
pub(crate) async fn default_control_owner<'a>(
    connection: &mut PgConnection,
    workspace: &str,
    holders: &'a HashMap<ResponsibilityKey, String>,
    entry_id: &str,
    fallback: &'a str,
) -> Result<&'a str, AppError> {
    let Some(holder) = of_entry(entry_id).and_then(|key| holders.get(&key)) else {
        return Ok(fallback);
    };
    match access::require_admitted_member(connection, workspace, holder, &CONTROL_OWNERS).await {
        Ok(()) => Ok(holder),
        Err(_) => Ok(fallback),
    }
}

/// The library entry IDs carrying `key`.
fn entries_of(key: ResponsibilityKey) -> Vec<String> {
    loaded()
        .as_ref()
        .map(|map| {
            map.iter()
                .filter(|(_, held)| **held == key)
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// One responsibility as it stands.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramResponsibility {
    key: ResponsibilityKey,
    name: String,
    description: String,
    /// The number of changes; 0 while it was never changed.
    revision: i32,
    #[schema(required = true)]
    holder_member_id: Option<String>,
    #[schema(required = true)]
    holder: Option<PersonRef>,
    /// When the current holder took it.
    #[schema(required = true)]
    held_since: Option<DateTime<Utc>>,
    /// Controls in the workspace adopted from starter entries that carry this responsibility.
    controls: i64,
}

/// One change of a responsibility: a new holder, a new name or description, or both.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResponsibilityChange {
    #[sqlx(try_from = "String")]
    key: ResponsibilityKeyText,
    revision: i32,
    name: String,
    #[schema(required = true)]
    holder_member_id: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    holder: Option<PersonRef>,
    #[schema(required = true)]
    previous_holder_member_id: Option<String>,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    previous_holder: Option<PersonRef>,
    /// The holder changed in this revision.
    holder_changed: bool,
    changed_at: DateTime<Utc>,
    changed_by_member_id: String,
    #[sqlx(json)]
    changed_by: PersonRef,
}

/// A responsibility key read back from the database.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(transparent)]
#[schema(as = ResponsibilityKey)]
pub struct ResponsibilityKeyText(ResponsibilityKey);

impl TryFrom<String> for ResponsibilityKeyText {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        ResponsibilityKey::parse(&value)
            .map(Self)
            .ok_or_else(|| format!("unknown responsibility {value}"))
    }
}

impl NamesPeople for ProgramResponsibility {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.holder.iter_mut().collect()
    }
}

impl NamesPeople for ResponsibilityChange {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people: Vec<&mut PersonRef> = vec![&mut self.changed_by];
        people.extend(self.holder.iter_mut());
        people.extend(self.previous_holder.iter_mut());
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramResponsibilities {
    access: Member,
    responsibilities: Vec<ProgramResponsibility>,
    /// Every change, newest first (at most 500).
    history: Vec<ResponsibilityChange>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProgramResponsibilityResponse {
    access: Member,
    responsibility: ProgramResponsibility,
    /// This responsibility's changes, newest first.
    history: Vec<ResponsibilityChange>,
}

/// Changes a responsibility's holder, name or description.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateProgramResponsibility {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// The revision the change was made on; 0 for a responsibility never changed.
    #[schema(minimum = 0)]
    expected_revision: i32,
    #[schema(min_length = 1, max_length = 120)]
    name: String,
    #[schema(min_length = 1, max_length = 2000)]
    description: String,
    /// The member who holds it from now on; null leaves it without a holder.
    #[schema(required = true)]
    holder_member_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenItemsQuery {
    member: String,
}

/// An open item a member holds in a responsibility, named the way the member handover names it.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResponsibilityOpenItem {
    /// `control` or `evidence_request`, the handover's kinds.
    kind: String,
    id: String,
    /// The control an evidence request belongs to.
    #[schema(required = true)]
    parent_id: Option<String>,
    title: String,
}

/// The open items a member holds in a responsibility: the controls they own that carry it, and
/// the evidence requests of those controls waiting for their submission.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResponsibilityOpenItems {
    access: Member,
    key: ResponsibilityKey,
    member_id: String,
    items: Vec<ResponsibilityOpenItem>,
}

#[derive(FromRow)]
struct LatestRow {
    responsibility: String,
    revision: i32,
    name: String,
    description: String,
    holder_member_id: Option<String>,
    #[sqlx(json(nullable))]
    holder: Option<PersonRef>,
}

fn path_key(raw: &str) -> Result<ResponsibilityKey, AppError> {
    ResponsibilityKey::parse(raw).ok_or_else(not_found)
}

fn history_sql(filter: &str) -> String {
    format!(
        "SELECT change.responsibility AS key, change.revision, change.name,
                change.holder_member_id, {holder} AS holder,
                change.previous_holder_member_id, {previous} AS previous_holder,
                change.holder_member_id IS DISTINCT FROM change.previous_holder_member_id
                    AS holder_changed,
                change.changed_at, change.changed_by_member_id, {changed_by} AS changed_by
         FROM program_responsibility_changes change
         WHERE change.workspace_id = $1 {filter}
         ORDER BY change.changed_at DESC, change.id DESC
         LIMIT {HISTORY_MAX}",
        holder = person_json("change.workspace_id", "change.holder_member_id"),
        previous = person_json("change.workspace_id", "change.previous_holder_member_id"),
        changed_by = person_json("change.workspace_id", "change.changed_by_member_id"),
    )
}

async fn history(
    connection: &mut PgConnection,
    workspace: &str,
    key: Option<ResponsibilityKey>,
) -> Result<Vec<ResponsibilityChange>, AppError> {
    let filter = if key.is_some() {
        "AND change.responsibility = $2"
    } else {
        "AND $2::text IS NULL"
    };
    sqlx::query_as(sqlx::AssertSqlSafe(history_sql(filter)))
        .bind(workspace)
        .bind(key.map(ResponsibilityKey::as_str))
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Controls adopted from a starter entry, per responsibility.
async fn control_counts(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashMap<ResponsibilityKey, i64>, AppError> {
    let entries = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
        "SELECT entry.library_entry_id
         FROM control_adoption_entries entry
         JOIN ({controls}) control ON control.id = entry.control_id
         WHERE entry.workspace_id = $1 AND entry.library_entry_id IS NOT NULL",
        controls = current_control_definitions(),
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut counts = HashMap::new();
    for entry in entries {
        if let Some(key) = of_entry(&entry) {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    Ok(counts)
}

/// Every responsibility as it stands, in the shipped order.
async fn current(
    connection: &mut PgConnection,
    workspace: &str,
    full_history: &[ResponsibilityChange],
) -> Result<Vec<ProgramResponsibility>, AppError> {
    let rows = sqlx::query_as::<_, LatestRow>(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT ON (change.responsibility)
                change.responsibility, change.revision, change.name, change.description,
                change.holder_member_id, {holder} AS holder
         FROM program_responsibility_changes change
         WHERE change.workspace_id = $1
         ORDER BY change.responsibility, change.revision DESC",
        holder = person_json("change.workspace_id", "change.holder_member_id"),
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut latest: HashMap<ResponsibilityKey, LatestRow> = rows
        .into_iter()
        .filter_map(|row| Some((ResponsibilityKey::parse(&row.responsibility)?, row)))
        .collect();
    let counts = control_counts(connection, workspace).await?;
    Ok(ResponsibilityKey::ALL
        .into_iter()
        .map(|key| {
            let controls = counts.get(&key).copied().unwrap_or(0);
            match latest.remove(&key) {
                Some(row) => ProgramResponsibility {
                    key,
                    held_since: held_since(full_history, key, row.holder_member_id.as_deref()),
                    name: row.name,
                    description: row.description,
                    revision: row.revision,
                    holder_member_id: row.holder_member_id,
                    holder: row.holder,
                    controls,
                },
                None => ProgramResponsibility {
                    key,
                    name: key.default_name().to_owned(),
                    description: key.default_description().to_owned(),
                    revision: 0,
                    holder_member_id: None,
                    holder: None,
                    held_since: None,
                    controls,
                },
            }
        })
        .collect())
}

/// When the current holder took the responsibility: the change that last gave it to them.
fn held_since(
    history: &[ResponsibilityChange],
    key: ResponsibilityKey,
    holder: Option<&str>,
) -> Option<DateTime<Utc>> {
    holder?;
    history
        .iter()
        .filter(|change| change.key.0 == key && change.holder_changed)
        .find(|change| change.holder_member_id.as_deref() == holder)
        .map(|change| change.changed_at)
}

#[utoipa::path(
    get, path = "/api/program/responsibilities", operation_id = "listProgramResponsibilities",
    responses(
        (status = 200, description = "The program responsibilities, each with its holder, and every change newest first", body = ProgramResponsibilities),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "The responsibilities could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ProgramResponsibilities>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut history = history(&mut tx, &member.workspace_id, None).await?;
    let mut responsibilities = current(&mut tx, &member.workspace_id, &history).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, responsibilities.iter_mut());
    people::as_seen_by(member.role, history.iter_mut());
    Ok(Json(ProgramResponsibilities {
        access: member,
        responsibilities,
        history,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateDigest<'a> {
    key: &'a str,
    expected_revision: i32,
    name: &'a str,
    description: &'a str,
    holder_member_id: Option<&'a str>,
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<(String, Vec<u8>)>, AppError> {
    sqlx::query_as(
        "SELECT responsibility, request_digest FROM program_responsibility_changes
         WHERE workspace_id = $1 AND changed_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn respond(
    connection: &mut PgConnection,
    member: &Member,
    key: ResponsibilityKey,
) -> Result<(ProgramResponsibility, Vec<ResponsibilityChange>), AppError> {
    let full = history(&mut *connection, &member.workspace_id, Some(key)).await?;
    let responsibility = current(connection, &member.workspace_id, &full)
        .await?
        .into_iter()
        .find(|responsibility| responsibility.key == key)
        .ok_or_else(not_found)?;
    Ok((responsibility, full))
}

#[utoipa::path(
    put, path = "/api/program/responsibilities/{key}", operation_id = "updateProgramResponsibility",
    params(("key" = ResponsibilityKey, Path, description = "The responsibility")),
    request_body = UpdateProgramResponsibility,
    responses(
        (status = 200, description = "The responsibility after the change, or the change already recorded for this request ID", body = ProgramResponsibilityResponse),
        (status = 400, description = "Invalid name, description, holder or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "Responsibility or holder unavailable in this scope", body = ApiError),
        (status = 409, description = "The responsibility changed since it was read, or the request ID was reused", body = ApiError),
        (status = 500, description = "The change could not be recorded", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateProgramResponsibility>, JsonRejection>,
) -> Result<(StatusCode, Json<ProgramResponsibilityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let key = path_key(&raw_key)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id)
        || input.expected_revision < 0
        || input
            .holder_member_id
            .as_deref()
            .is_some_and(|id| !valid_id(id))
    {
        return Err(invalid());
    }
    let name = text(&input.name, NAME_MAX)?;
    let description = text(&input.description, limits::TEXT_MAX)?;
    let holder = input.holder_member_id.as_deref();
    let digest = Sha256::digest(
        serde_json::to_vec(&UpdateDigest {
            key: key.as_str(),
            expected_revision: input.expected_revision,
            name: &name,
            description: &description,
            holder_member_id: holder,
        })
        .map_err(|_| invalid())?,
    )
    .to_vec();

    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    if let Some((recorded_key, recorded)) = by_request(&mut tx, &member, &input.request_id).await? {
        if recorded != digest || recorded_key != key.as_str() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let (responsibility, history) = respond(&mut tx, &member, key).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(seen(member, responsibility, history))));
    }

    let latest = sqlx::query_as::<_, (i32, Option<String>)>(
        "SELECT revision, holder_member_id FROM program_responsibility_changes
         WHERE workspace_id = $1 AND responsibility = $2
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(&member.workspace_id)
    .bind(key.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (revision, previous_holder) = latest.unwrap_or((0, None));
    if revision != input.expected_revision {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let next = revision
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
    if let Some(holder) = holder {
        // A holder is a member of the workspace in any role; a deactivated member is not one.
        let belongs: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM workspace_members
                            WHERE workspace_id = $1 AND member_id = $2 FOR SHARE)",
        )
        .bind(&member.workspace_id)
        .bind(holder)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if !belongs {
            return Err(not_found());
        }
    }
    sqlx::query(
        "INSERT INTO program_responsibility_changes
            (workspace_id, responsibility, revision, name, description, holder_member_id,
             previous_holder_member_id, changed_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&member.workspace_id)
    .bind(key.as_str())
    .bind(next)
    .bind(&name)
    .bind(&description)
    .bind(holder)
    .bind(previous_holder.as_deref())
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&digest)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let (responsibility, history) = respond(&mut tx, &member, key).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::OK, Json(seen(member, responsibility, history))))
}

fn seen(
    member: Member,
    mut responsibility: ProgramResponsibility,
    mut history: Vec<ResponsibilityChange>,
) -> ProgramResponsibilityResponse {
    people::as_seen_by(member.role, std::iter::once(&mut responsibility));
    people::as_seen_by(member.role, history.iter_mut());
    ProgramResponsibilityResponse {
        access: member,
        responsibility,
        history,
    }
}

/// The open items `member_id` holds in responsibility `key`.
pub(crate) async fn open_items_of(
    connection: &mut PgConnection,
    workspace: &str,
    key: ResponsibilityKey,
    member_id: &str,
) -> Result<Vec<ResponsibilityOpenItem>, AppError> {
    let entries = entries_of(key);
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH carried AS (
             SELECT DISTINCT entry.control_id
             FROM control_adoption_entries entry
             WHERE entry.workspace_id = $1 AND entry.control_id IS NOT NULL
               AND entry.library_entry_id = ANY($3)
         )
         SELECT 'control' AS kind, control.id::text AS id, NULL::text AS parent_id,
                control.definition->>'title' AS title
         FROM ({controls}) control
         JOIN carried ON carried.control_id = control.id
         WHERE control.definition->>'ownerMemberId' = $2
         UNION ALL
         SELECT 'evidence_request' AS kind, pinned.id, pinned.control_id AS parent_id,
                pinned.control_title AS title
         FROM (
             SELECT {fields}
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             WHERE request.workspace_id = $1
               AND request.assignee_member_id = $2
               AND control.retired_at IS NULL
               AND request.control_id IN (SELECT control_id FROM carried)
               AND {REQUEST_AWAITING_SUBMISSION}
         ) pinned
         ORDER BY kind, title, id",
        controls = current_control_definitions(),
        fields = pinned_request_fields(),
    )))
    .bind(workspace)
    .bind(member_id)
    .bind(&entries)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/program/responsibilities/{key}/open-items",
    operation_id = "listProgramResponsibilityOpenItems",
    params(
        ("key" = ResponsibilityKey, Path, description = "The responsibility"),
        ("member" = String, Query, description = "The member whose open items to list")
    ),
    responses(
        (status = 200, description = "The controls the member owns that carry this responsibility, and those controls' evidence requests waiting for the member's submission", body = ResponsibilityOpenItems),
        (status = 400, description = "Invalid member ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Responsibility unavailable", body = ApiError),
        (status = 500, description = "The open items could not be read", body = ApiError)
    )
)]
pub async fn open_items(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    query: Result<Query<OpenItemsQuery>, QueryRejection>,
) -> Result<Json<ResponsibilityOpenItems>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let key = path_key(&raw_key)?;
    let Query(query) = query.map_err(|_| invalid())?;
    if !valid_id(&query.member) {
        return Err(invalid());
    }
    let items = open_items_of(&mut tx, &member.workspace_id, key, &query.member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ResponsibilityOpenItems {
        access: member,
        key,
        member_id: query.member,
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_starter_entry_carries_one_responsibility() {
        require_valid().expect("shipped map is valid");
        let library = library::shipped().expect("library");
        for entry in &library.entries {
            assert!(of_entry(&entry.id).is_some(), "{} has none", entry.id);
        }
    }

    #[test]
    fn a_map_missing_or_naming_an_unknown_entry_is_refused() {
        let ids = vec!["a".to_owned(), "b".to_owned()];
        let missing = r#"{"formatVersion":1,"note":"n","entries":{"a":"privacy"}}"#;
        assert!(parse(missing, &ids).is_err());
        let extra = r#"{"formatVersion":1,"note":"n","entries":{"a":"privacy","b":"program","c":"program"}}"#;
        assert!(parse(extra, &ids).is_err());
        let unknown_key = r#"{"formatVersion":1,"note":"n","entries":{"a":"privacy","b":"legal"}}"#;
        assert!(parse(unknown_key, &ids).is_err());
        let ok = r#"{"formatVersion":1,"note":"n","entries":{"a":"privacy","b":"program"}}"#;
        assert_eq!(parse(ok, &ids).expect("valid").len(), 2);
    }

    #[test]
    fn keys_read_back_in_their_wire_form() {
        for key in ResponsibilityKey::ALL {
            assert_eq!(ResponsibilityKey::parse(key.as_str()), Some(key));
            assert_eq!(
                serde_json::to_value(key).expect("json"),
                serde_json::Value::String(key.as_str().to_owned())
            );
        }
    }
}
