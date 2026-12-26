//! The asset list with its filters as a CSV file.

use axum::{
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use open_compliance_core::{
    file_turns,
    register_csv_export::{
        CsvSeparator, ExportQuery, RegisterCsv, day, list, moment, refuse_more, write_file,
    },
};
use serde_json::Value;

use super::{
    ASSET_COLUMNS, Asset, ConnectorDecision, FILTERS, FilterQuery, Filters, OPENAPI_TAG, ORDER,
    RECORD_DETAILS,
};
use crate::{ApiError, AppError, AppState, access, errors, limits::EXPORT_ROWS_MAX};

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
        Some(Value::Array(values)) => list(values.iter().filter_map(Value::as_str)),
        _ => String::new(),
    }
}

fn cells(asset: &Asset) -> [String; HEADER.len()] {
    let scope = match (&asset.scope_entry, &asset.connector_scope) {
        (Some(entry), _) => entry.name.as_str(),
        (None, Some(scope)) if scope.decision == ConnectorDecision::OutOfScope => "Out of scope",
        _ => "",
    };
    let reason = asset
        .connector_scope
        .as_ref()
        .and_then(|scope| scope.reason.clone());
    let owner = asset.owner.as_ref().map(|owner| owner.name_or_not_set());
    [
        asset.name.clone(),
        asset.kind.clone(),
        asset
            .provider
            .as_deref()
            .unwrap_or(super::MANUAL)
            .to_owned(),
        detail(asset, "service"),
        detail(asset, "account"),
        detail(asset, "accountName"),
        detail(asset, "region"),
        asset.provider_id.clone().unwrap_or_default(),
        asset.state.clone(),
        owner.unwrap_or_default().to_owned(),
        scope.to_owned(),
        reason.unwrap_or_default(),
        list(&asset.classification),
        asset.description.clone().unwrap_or_default(),
        day(asset.review_due_on),
        moment(Some(asset.first_seen_at)),
        moment(Some(asset.last_seen_at)),
        detail(asset, "tags"),
    ]
}

#[utoipa::path(
    get,
    path = "/api/assets/export",
    operation_id = "exportAssets",
    tag = OPENAPI_TAG,
    params(
        FilterQuery,
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every asset that matches the filters, one row each, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter is not one the list knows", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access is required", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 assets match (`export_too_large`)", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: RawQuery,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut query = ExportQuery::read(query)?;
    let separator = query.take("separator")?.unwrap_or_default();
    let filters = Filters::new(query.filters::<FilterQuery>()?)?;
    let sql = format!(
        "SELECT {ASSET_COLUMNS}, {RECORD_DETAILS}
         FROM assets asset WHERE {FILTERS}
         ORDER BY {ORDER} LIMIT $11"
    );
    let assets = filters
        .bind(
            sqlx::query_as::<_, Asset>(sqlx::AssertSqlSafe(sql)),
            &member.workspace_id,
        )
        .bind(EXPORT_ROWS_MAX as i64 + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(assets.len() > EXPORT_ROWS_MAX)?;
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        for asset in &assets {
            file.row(&cells(asset));
        }
        file.download("assets")
    })
    .await
}
