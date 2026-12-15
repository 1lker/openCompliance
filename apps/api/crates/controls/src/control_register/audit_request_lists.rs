//! Starter audit request lists: what an auditor commonly asks for in an examination, written in
//! the project's own words, each request tied to the shipped evidence items that answer it. The
//! lists ship with the build and are validated before the server starts.
//!
//! Reading a list tells operators how ready the workspace is for each request, from the state of
//! the evidence items its controls adopted from those shipped items. Adding a list's requests to
//! an engagement goes through the engagement's request import, keyed by [`ReadyRequest::key`].

use std::{collections::HashSet, io, sync::OnceLock};

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::evidence_items::{
    AdoptedItem, EvidenceItemState, adopted_from_library, due_soon_days, shipped as items,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, not_found},
    framework_packs::catalogue,
};

/// The lists shipped with this build, in the order they are offered.
const SHIPPED: [&str; 1] = [include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../starter-controls/audit-request-lists/soc2-security.json"
))];
const FORMAT_VERSION: u32 = 1;
const ID_MAX: usize = 48;
/// The engagement request import takes keys of up to 100 characters: list ID, slash, request ID.
const REQUEST_ID_MAX: usize = 48;
/// The engagement request title limit.
const TITLE_MAX: usize = 200;
const DETAIL_MAX: usize = 600;

/// What an auditor wants for a request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditRequestKind {
    /// One document or setting as it stands.
    PointInTime,
    /// A complete list of records the auditor samples from.
    Population,
    /// Records for the rows the auditor picked.
    Sample,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShippedRequest {
    id: String,
    title: String,
    /// What the auditor wants in a line; empty when the title says it all.
    #[serde(default)]
    detail: String,
    kind: AuditRequestKind,
    /// Shipped evidence items that answer the request.
    items: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShippedList {
    format_version: u32,
    id: String,
    version: String,
    name: String,
    note: String,
    /// Shipped framework packs the examination is about.
    frameworks: Vec<String>,
    requests: Vec<ShippedRequest>,
}

fn loaded() -> &'static Result<Vec<ShippedList>, Vec<String>> {
    static LISTS: OnceLock<Result<Vec<ShippedList>, Vec<String>>> = OnceLock::new();
    LISTS.get_or_init(|| {
        let known = match items::require_valid() {
            Ok(set) => set.items.iter().map(|item| item.id.as_str()).collect(),
            Err(error) => return Err(vec![error.to_string()]),
        };
        let frameworks: HashSet<&str> = catalogue::all()
            .iter()
            .map(|pack| pack.file.framework.as_str())
            .collect();
        parse(&SHIPPED, &known, &frameworks)
    })
}

/// Refuses to start when a shipped list fails validation; the error names the list and request.
pub fn require_valid() -> io::Result<()> {
    match loaded() {
        Ok(_) => Ok(()),
        Err(problems) => Err(io::Error::other(format!(
            "The shipped audit request lists failed validation: {}",
            problems.join("; ")
        ))),
    }
}

fn shipped() -> Result<&'static [ShippedList], AppError> {
    loaded().as_deref().map_err(|_| {
        tracing::error!("Shipped audit request lists failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
    })
}

fn parse(
    files: &[&str],
    known_items: &HashSet<&str>,
    frameworks: &HashSet<&str>,
) -> Result<Vec<ShippedList>, Vec<String>> {
    let mut problems = Vec::new();
    let mut lists = Vec::new();
    let mut ids = HashSet::new();
    for file in files {
        match serde_json::from_str::<ShippedList>(file) {
            Ok(list) => {
                if !ids.insert(list.id.clone()) {
                    problems.push(format!("list {}: duplicate id", list.id));
                }
                problems.extend(validate(&list, known_items, frameworks));
                lists.push(list);
            }
            Err(error) => problems.push(format!("malformed list: {error}")),
        }
    }
    if problems.is_empty() {
        Ok(lists)
    } else {
        Err(problems)
    }
}

fn validate(
    list: &ShippedList,
    known_items: &HashSet<&str>,
    frameworks: &HashSet<&str>,
) -> Vec<String> {
    let name = &list.id;
    let mut problems = Vec::new();
    if list.format_version != FORMAT_VERSION {
        problems.push(format!("list {name}: unsupported format version"));
    }
    if list.id.len() > ID_MAX || !slug_shape(&list.id) {
        problems.push(format!("list {name}: invalid id"));
    }
    if !single_line(&list.version, 32) || !single_line(&list.name, TITLE_MAX) {
        problems.push(format!(
            "list {name}: needs a version and a name on one line"
        ));
    }
    if list.note.trim().is_empty() || list.note.len() > 2_000 {
        problems.push(format!("list {name}: needs a note"));
    }
    if list.frameworks.is_empty() {
        problems.push(format!("list {name}: names no framework"));
    }
    for framework in &list.frameworks {
        if !frameworks.contains(framework.as_str()) {
            problems.push(format!("list {name}: unknown framework {framework}"));
        }
    }
    if list.requests.is_empty() {
        problems.push(format!("list {name}: lists no requests"));
    }
    let mut ids = HashSet::new();
    for request in &list.requests {
        let id = &request.id;
        if id.len() > REQUEST_ID_MAX || !slug_shape(id) || !ids.insert(id.as_str()) {
            problems.push(format!("list {name} request {id}: invalid or duplicate id"));
        }
        if !single_line(&request.title, TITLE_MAX) {
            problems.push(format!("list {name} request {id}: invalid title"));
        }
        if !request.detail.is_empty() && !single_line(&request.detail, DETAIL_MAX) {
            problems.push(format!("list {name} request {id}: invalid detail"));
        }
        if request.items.is_empty() {
            problems.push(format!("list {name} request {id}: names no evidence item"));
        }
        let mut seen = HashSet::new();
        for item in &request.items {
            if !known_items.contains(item.as_str()) || !seen.insert(item.as_str()) {
                problems.push(format!(
                    "list {name} request {id}: unknown or repeated evidence item {item}"
                ));
            }
        }
    }
    problems
}

fn single_line(value: &str, max: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed == value
        && value.chars().count() <= max
        && !value.chars().any(char::is_control)
}

fn slug_shape(value: &str) -> bool {
    value.split('-').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

/// How ready the workspace is to answer a request, from the evidence items its controls adopted
/// from the request's shipped items. Items no control adopted are left out of the rule while at
/// least one was adopted.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditRequestReadiness {
    /// An adopted item has no evidence yet.
    Missing,
    /// An adopted item's periodic evidence is older than one interval.
    Stale,
    /// An adopted item's periodic evidence falls due within the due-soon window.
    DueSoon,
    /// Every adopted item that applies has current evidence.
    Ready,
    /// Every adopted item is marked not applicable, or its control is excluded.
    NotApplicable,
    /// No control adopted any of the request's items.
    NotSetUp,
}

fn readiness(states: &[Option<EvidenceItemState>]) -> AuditRequestReadiness {
    let adopted: Vec<EvidenceItemState> = states.iter().flatten().copied().collect();
    if adopted.is_empty() {
        return AuditRequestReadiness::NotSetUp;
    }
    let applying: Vec<EvidenceItemState> = adopted
        .into_iter()
        .filter(|state| *state != EvidenceItemState::NotApplicable)
        .collect();
    if applying.is_empty() {
        return AuditRequestReadiness::NotApplicable;
    }
    let has = |state| applying.contains(&state);
    if has(EvidenceItemState::Missing) {
        AuditRequestReadiness::Missing
    } else if has(EvidenceItemState::Stale) {
        AuditRequestReadiness::Stale
    } else if has(EvidenceItemState::DueSoon) {
        AuditRequestReadiness::DueSoon
    } else {
        AuditRequestReadiness::Ready
    }
}

/// How many of a list's requests stand at each readiness.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestReadinessCounts {
    ready: usize,
    due_soon: usize,
    stale: usize,
    missing: usize,
    not_applicable: usize,
    not_set_up: usize,
}

impl AuditRequestReadinessCounts {
    fn add(&mut self, readiness: AuditRequestReadiness) {
        let count = match readiness {
            AuditRequestReadiness::Ready => &mut self.ready,
            AuditRequestReadiness::DueSoon => &mut self.due_soon,
            AuditRequestReadiness::Stale => &mut self.stale,
            AuditRequestReadiness::Missing => &mut self.missing,
            AuditRequestReadiness::NotApplicable => &mut self.not_applicable,
            AuditRequestReadiness::NotSetUp => &mut self.not_set_up,
        };
        *count += 1;
    }
}

/// A shipped list with how ready the workspace is for it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestListSummary {
    id: String,
    version: String,
    name: String,
    note: String,
    frameworks: Vec<String>,
    /// Whether the workspace has an active pack of one of the list's frameworks.
    framework_active: bool,
    request_count: usize,
    counts: AuditRequestReadinessCounts,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestLists {
    access: Member,
    lists: Vec<AuditRequestListSummary>,
}

/// A shipped item a request names, and the workspace item adopted from it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestListItem {
    library_item_id: String,
    /// The adopted item's name, or the shipped name when no control adopted it.
    name: String,
    /// The adopted item's state; null when no control adopted it.
    #[schema(required = true)]
    state: Option<EvidenceItemState>,
    /// When periodic evidence falls due again.
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
    #[schema(required = true)]
    control_id: Option<String>,
    #[schema(required = true)]
    control_title: Option<String>,
    #[schema(required = true)]
    item_id: Option<String>,
}

/// One request of a list with how ready the workspace is to answer it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadyRequest {
    id: String,
    /// The key that adds the request to an engagement through its request import.
    key: String,
    title: String,
    detail: String,
    kind: AuditRequestKind,
    readiness: AuditRequestReadiness,
    items: Vec<AuditRequestListItem>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequestListReadiness {
    access: Member,
    #[serde(flatten)]
    list: AuditRequestListSummary,
    /// In the list's order.
    requests: Vec<ReadyRequest>,
}

async fn active_frameworks(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<String>, AppError> {
    sqlx::query_scalar(
        "SELECT DISTINCT p.framework FROM framework_packs p
         WHERE p.workspace_id = $1
           AND COALESCE((SELECT a.active FROM framework_pack_activations a
                         WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                         ORDER BY a.id DESC LIMIT 1), false)",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The list's requests with their readiness, read from the adopted items.
fn ready_requests(list: &ShippedList, adopted: &[AdoptedItem]) -> Vec<ReadyRequest> {
    let shipped_names = items::require_valid().ok();
    list.requests
        .iter()
        .map(|request| {
            let items: Vec<AuditRequestListItem> = request
                .items
                .iter()
                .map(|library_id| {
                    let best = adopted
                        .iter()
                        .filter(|adopted| {
                            adopted.item.library_item_id.as_deref() == Some(library_id.as_str())
                        })
                        .min_by_key(|adopted| state_rank(adopted_state(adopted)));
                    match best {
                        Some(adopted) => AuditRequestListItem {
                            library_item_id: library_id.clone(),
                            name: adopted.item.definition.name.clone(),
                            state: Some(adopted_state(adopted)),
                            due_on: adopted.item.due_on,
                            control_id: Some(adopted.control_id.clone()),
                            control_title: Some(adopted.control_title.clone()),
                            item_id: Some(adopted.item.id.clone()),
                        },
                        None => AuditRequestListItem {
                            library_item_id: library_id.clone(),
                            name: shipped_names
                                .and_then(|set| set.items.iter().find(|i| i.id == *library_id))
                                .map_or_else(|| library_id.clone(), |item| item.name.clone()),
                            state: None,
                            due_on: None,
                            control_id: None,
                            control_title: None,
                            item_id: None,
                        },
                    }
                })
                .collect();
            let states: Vec<Option<EvidenceItemState>> =
                items.iter().map(|item| item.state).collect();
            ReadyRequest {
                id: request.id.clone(),
                key: format!("{}/{}", list.id, request.id),
                title: request.title.clone(),
                detail: request.detail.clone(),
                kind: request.kind,
                readiness: readiness(&states),
                items,
            }
        })
        .collect()
}

/// An item of an excluded control does not apply, whatever its own status.
fn adopted_state(adopted: &AdoptedItem) -> EvidenceItemState {
    if adopted.control_applicable {
        adopted.item.state
    } else {
        EvidenceItemState::NotApplicable
    }
}

/// Which of two copies of one shipped item answers the request best.
const fn state_rank(state: EvidenceItemState) -> u8 {
    match state {
        EvidenceItemState::Current => 0,
        EvidenceItemState::DueSoon => 1,
        EvidenceItemState::Stale => 2,
        EvidenceItemState::Missing => 3,
        EvidenceItemState::NotApplicable => 4,
    }
}

async fn read_list(
    connection: &mut PgConnection,
    workspace_id: &str,
    list: &ShippedList,
    active: &[String],
    due_soon_days: Option<u16>,
) -> Result<(AuditRequestListSummary, Vec<ReadyRequest>), AppError> {
    let library_ids: Vec<String> = list
        .requests
        .iter()
        .flat_map(|request| request.items.iter().cloned())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let adopted =
        adopted_from_library(connection, workspace_id, &library_ids, due_soon_days).await?;
    let requests = ready_requests(list, &adopted);
    let mut counts = AuditRequestReadinessCounts::default();
    for request in &requests {
        counts.add(request.readiness);
    }
    Ok((
        AuditRequestListSummary {
            id: list.id.clone(),
            version: list.version.clone(),
            name: list.name.clone(),
            note: list.note.clone(),
            frameworks: list.frameworks.clone(),
            framework_active: list.frameworks.iter().any(|f| active.contains(f)),
            request_count: requests.len(),
            counts,
        },
        requests,
    ))
}

#[utoipa::path(
    get, path = "/api/audit-request-lists", operation_id = "listAuditRequestLists",
    responses(
        (status = 200, description = "The shipped starter request lists, each with how many of its requests the workspace is ready for", body = AuditRequestLists),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 500, description = "The lists could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<Json<AuditRequestLists>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let days = due_soon_days(window);
    let active = active_frameworks(&mut tx, &member.workspace_id).await?;
    let mut lists = Vec::new();
    for list in shipped()? {
        let (summary, _) = read_list(&mut tx, &member.workspace_id, list, &active, days).await?;
        lists.push(summary);
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditRequestLists {
        access: member,
        lists,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-request-lists/{id}", operation_id = "readAuditRequestList",
    params(("id" = String, Path, description = "Starter request list ID")),
    responses(
        (status = 200, description = "Every request of the list with how ready the workspace is to answer it and the evidence items behind it", body = AuditRequestListReadiness),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "No such list", body = ApiError),
        (status = 500, description = "The list could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
) -> Result<Json<AuditRequestListReadiness>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let list = shipped()?
        .iter()
        .find(|list| list.id == id)
        .ok_or_else(not_found)?;
    let active = active_frameworks(&mut tx, &member.workspace_id).await?;
    let (summary, requests) = read_list(
        &mut tx,
        &member.workspace_id,
        list,
        &active,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditRequestListReadiness {
        access: member,
        list: summary,
        requests,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists() -> Result<Vec<ShippedList>, Vec<String>> {
        let set = items::require_valid().unwrap();
        let known = set.items.iter().map(|item| item.id.as_str()).collect();
        let frameworks = catalogue::all()
            .iter()
            .map(|pack| pack.file.framework.as_str())
            .collect();
        parse(&SHIPPED, &known, &frameworks)
    }

    #[test]
    fn the_shipped_lists_are_valid_and_name_only_shipped_items() {
        require_valid().unwrap();
        let lists = lists().unwrap();
        assert!(lists.iter().all(|list| !list.requests.is_empty()));
        for list in &lists {
            for request in &list.requests {
                assert!(format!("{}/{}", list.id, request.id).len() <= 100);
            }
        }
    }

    #[test]
    fn a_list_naming_an_unknown_item_or_framework_is_refused_by_name() {
        let mut file: serde_json::Value = serde_json::from_str(SHIPPED[0]).unwrap();
        file["frameworks"] = serde_json::json!(["no-such-framework"]);
        file["requests"][0]["items"] = serde_json::json!(["access-review/no-such-item"]);
        file["requests"][1]["id"] = file["requests"][0]["id"].clone();
        let text = file.to_string();
        let set = items::require_valid().unwrap();
        let known = set.items.iter().map(|item| item.id.as_str()).collect();
        let frameworks = catalogue::all()
            .iter()
            .map(|pack| pack.file.framework.as_str())
            .collect();
        let problems = parse(&[&text], &known, &frameworks).unwrap_err().join("; ");
        assert!(
            problems.contains("unknown framework no-such-framework"),
            "{problems}"
        );
        assert!(
            problems.contains("access-review/no-such-item"),
            "{problems}"
        );
        assert!(problems.contains("invalid or duplicate id"), "{problems}");
    }

    #[test]
    fn readiness_follows_the_least_ready_adopted_item() {
        use AuditRequestReadiness as R;
        use EvidenceItemState as S;
        assert_eq!(readiness(&[None, None]), R::NotSetUp);
        assert_eq!(readiness(&[Some(S::Current), None]), R::Ready);
        assert_eq!(readiness(&[Some(S::Current), Some(S::DueSoon)]), R::DueSoon);
        assert_eq!(readiness(&[Some(S::Stale), Some(S::DueSoon)]), R::Stale);
        assert_eq!(readiness(&[Some(S::Stale), Some(S::Missing)]), R::Missing);
        assert_eq!(
            readiness(&[Some(S::NotApplicable), Some(S::Current)]),
            R::Ready
        );
        assert_eq!(readiness(&[Some(S::NotApplicable), None]), R::NotApplicable);
    }
}
