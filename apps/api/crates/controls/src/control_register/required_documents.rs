//! Document evidence across active packs. A control can satisfy several requirements or packs.
use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    PAGE_SIZE, TITLE_MAX, TODAY_UTC, current_control_definitions,
    evidence_items::{
        EvidenceItemDefinition, EvidenceItemNeed, EvidenceItemState, EvidenceItemStatus,
        due_soon_days, item_asked_sql, item_state_with_fallback, latest_covering_evidence_on_sql,
        parse_interval,
    },
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{database_unavailable, invalid, not_found},
    framework_packs::applicability::REQUIREMENT_APPLIES,
    validation::positive_id,
};

#[derive(FromRow)]
struct Row {
    id: i64,
    control_id: i64,
    control_title: String,
    can_pin: bool,
    control_interval: Option<String>,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
    today: NaiveDate,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredDocument {
    id: String,
    control_id: String,
    control_title: String,
    can_pin: bool,
    name: String,
    providing_role: String,
    need: EvidenceItemNeed,
    state: EvidenceItemState,
    #[schema(required = true)]
    due_on: Option<NaiveDate>,
}

/// Totals for the member's entire list, before taking a cursor page.
#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredDocumentCounts {
    missing: usize,
    due_or_stale: usize,
    collected: usize,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredDocumentPage {
    access: Member,
    items: Vec<RequiredDocument>,
    counts: RequiredDocumentCounts,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[derive(Deserialize)]
pub struct RequiredDocumentQuery {
    after: Option<String>,
    search: Option<String>,
}

#[utoipa::path(
    get, path = "/api/required-documents", operation_id = "listRequiredDocuments",
    params(
        ("after" = Option<String>, Query, description = "Use nextAfter from the preceding page"),
        ("search" = Option<String>, Query, description = "Search item names, controls and providing roles")
    ),
    responses(
        (status = 200, description = "Active document items by state, required before suggested within each group", body = RequiredDocumentPage),
        (status = 400, description = "Invalid cursor or search", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Documents unavailable to this role", body = ApiError),
        (status = 404, description = "Cursor item unavailable in this workspace", body = ApiError),
        (status = 500, description = "Items could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<RequiredDocumentQuery>, QueryRejection>,
) -> Result<Json<RequiredDocumentPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let after = query.after.as_deref().map(positive_id).transpose()?;
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty());
    if search.is_some_and(|q| q.contains('\0') || q.chars().count() > TITLE_MAX) {
        return Err(invalid());
    }
    let latest_on = latest_covering_evidence_on_sql("i", "latest.definition", "c.revision", None);
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.control_id, c.definition->>'title' AS control_title,
                ($2::text IS NULL OR c.definition->>'ownerMemberId' = $2) AS can_pin,
                c.definition->>'evidenceInterval' AS control_interval,
                latest.definition, {latest_on} AS latest_on, {TODAY_UTC} AS today
         FROM control_evidence_items i
         JOIN ({controls}) c ON c.id = i.control_id
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE i.workspace_id = $1 AND c.definition->>'applicability' <> 'excluded'
           AND latest.status = 'active' AND latest.definition->>'type' = 'document'
           AND {asked}
           AND ($3::text IS NULL
                OR strpos(lower(latest.definition->>'name'), lower($3)) > 0
                OR strpos(lower(c.definition->>'title'), lower($3)) > 0
                OR strpos(lower(latest.definition->>'providingRole'), lower($3)) > 0)
           AND EXISTS (
               SELECT 1 FROM framework_requirement_mappings m
               JOIN framework_pack_requirements r
                 ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
               JOIN framework_packs p
                 ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
               WHERE (m.workspace_id, m.control_id) = (i.workspace_id, i.control_id)
                 AND m.unmapped_at IS NULL AND {REQUIREMENT_APPLIES}
                 AND NOT p.superseded
                 AND (SELECT a.active FROM framework_pack_activations a
                      WHERE (a.workspace_id, a.pack_id) = (r.workspace_id, r.pack_id)
                      ORDER BY a.id DESC LIMIT 1)
           )",
        controls = current_control_definitions(),
        asked = item_asked_sql("i", None),
    )))
    .bind(&member.workspace_id)
    .bind(member.contribution_scope())
    .bind(search)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;

    // Group before slicing the page, using the same interval fallback and clock as the control.
    let days = due_soon_days(window);
    let mut counts = RequiredDocumentCounts::default();
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let DbJson(definition) = row.definition;
        let (state, due_on) = item_state_with_fallback(
            &definition,
            row.control_interval.as_deref().and_then(parse_interval),
            EvidenceItemStatus::Active,
            row.latest_on,
            row.today,
            days,
        );
        match state {
            EvidenceItemState::Missing => counts.missing += 1,
            EvidenceItemState::DueSoon | EvidenceItemState::Stale => counts.due_or_stale += 1,
            EvidenceItemState::Current => counts.collected += 1,
            EvidenceItemState::NotApplicable => continue,
        }
        items.push(RequiredDocument {
            id: row.id.to_string(),
            control_id: row.control_id.to_string(),
            control_title: row.control_title,
            can_pin: row.can_pin,
            name: definition.name,
            providing_role: definition.providing_role,
            need: definition.need,
            state,
            due_on,
        });
    }
    items.sort_unstable_by(|a, b| order(a).cmp(&order(b)));
    if let Some(id) = after {
        let cursor = id.to_string();
        let index = items
            .iter()
            .position(|item| item.id == cursor)
            .ok_or_else(not_found)?;
        items.drain(..=index);
    }
    let next_after = if items.len() > PAGE_SIZE {
        items.truncate(PAGE_SIZE);
        items.last().map(|item| item.id.clone())
    } else {
        None
    };
    Ok(Json(RequiredDocumentPage {
        access: member,
        counts,
        items,
        next_after,
    }))
}

fn order(item: &RequiredDocument) -> (u8, bool, &str, &str) {
    let group = match item.state {
        EvidenceItemState::Missing => 0,
        EvidenceItemState::DueSoon | EvidenceItemState::Stale => 1,
        EvidenceItemState::Current | EvidenceItemState::NotApplicable => 2,
    };
    (
        group,
        item.need == EvidenceItemNeed::Suggested,
        &item.name,
        &item.id,
    )
}
