//! The asset list with its filters as a CSV file.

use axum::{
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
    response::Response,
};
use chrono::{SecondsFormat, Utc};
use open_compliance_core::{
    attachment::{self, CSV_BOM},
    csv_export::{CRLF, write_row},
};
use serde_json::Value;

use super::{
    ASSET_COLUMNS, Asset, ConnectorDecision, FILTERS, FilterQuery, Filters, OPENAPI_TAG,
    RECORD_DETAILS,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, unprocessable},
};

/// The most assets one file holds. A workspace with more filters first.
const EXPORT_MAX: usize = 50_000;

const HEADER: [&str; 18] = [
    "Name",
    "Kind",
    "Source",
    "Service",
    "Cloud account",
    "Cloud account name",
    "Region",
    "Provider ID",
    "State",
    "Owner",
    "Scope",
    "Out of scope reason",
    "Classification",
    "Description",
    "Next review",
    "First seen",
    "Last seen",
    "Tags",
];

/// A text the provider reports, or a list of them.
fn detail(asset: &Asset, key: &str) -> String {
    match asset.details.get(key) {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("; "),
        _ => String::new(),
    }
}

fn render(assets: &[Asset]) -> std::io::Result<Vec<u8>> {
    let mut out = CSV_BOM.as_bytes().to_vec();
    write_row(&mut out, HEADER, CRLF)?;
    for asset in assets {
        let scope = match (&asset.scope_entry, &asset.connector_scope) {
            (Some(entry), _) => entry.name.as_str(),
            (None, Some(scope)) if scope.decision == ConnectorDecision::OutOfScope => {
                "Out of scope"
            }
            _ => "",
        };
        let reason = asset
            .connector_scope
            .as_ref()
            .and_then(|scope| scope.reason.as_deref());
        let owner = asset.owner.as_ref().map(|owner| {
            if owner.display_name.is_empty() {
                &owner.id
            } else {
                &owner.display_name
            }
        });
        let at = |time: chrono::DateTime<Utc>| time.to_rfc3339_opts(SecondsFormat::Secs, true);
        write_row(
            &mut out,
            [
                asset.name.as_str(),
                &asset.kind,
                asset.provider.as_deref().unwrap_or(super::MANUAL),
                &detail(asset, "service"),
                &detail(asset, "account"),
                &detail(asset, "accountName"),
                &detail(asset, "region"),
                asset.provider_id.as_deref().unwrap_or_default(),
                &asset.state,
                owner.map(String::as_str).unwrap_or_default(),
                scope,
                reason.unwrap_or_default(),
                &asset.classification.join("; "),
                asset.description.as_deref().unwrap_or_default(),
                &asset
                    .review_due_on
                    .map(|day| day.to_string())
                    .unwrap_or_default(),
                &at(asset.first_seen_at),
                &at(asset.last_seen_at),
                &detail(asset, "tags"),
            ],
            CRLF,
        )?;
    }
    Ok(out)
}

#[utoipa::path(
    get,
    path = "/api/assets/export",
    operation_id = "exportAssets",
    tag = OPENAPI_TAG,
    params(FilterQuery),
    responses(
        (status = 200, description = "Every asset that matches the filters, one row each, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter is not one the list knows", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access is required", body = ApiError),
        (status = 422, description = "More than 50,000 assets match (`export_too_large`)", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    filters: Result<Query<FilterQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(filters) = filters.map_err(|_| errors::invalid())?;
    let filters = Filters::new(filters)?;
    let sql = format!(
        "SELECT {ASSET_COLUMNS}, {RECORD_DETAILS}
         FROM assets asset WHERE {FILTERS}
         ORDER BY lower(asset.name), asset.id LIMIT $10"
    );
    let assets = filters
        .bind(
            sqlx::query_as::<_, Asset>(sqlx::AssertSqlSafe(sql)),
            &member.workspace_id,
        )
        .bind(EXPORT_MAX as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if assets.len() > EXPORT_MAX {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }
    let bytes = render(&assets).map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    Ok(attachment::response(
        "text/csv; charset=utf-8",
        &format!("assets-{}.csv", Utc::now().date_naive()),
        bytes,
    ))
}
