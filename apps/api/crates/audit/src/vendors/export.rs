//! The vendor list with its filters as a CSV file, under the headers the vendor import reads.

use axum::{
    Extension,
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use open_compliance_core::{
    file_turns,
    register_csv_export::{
        CsvSeparator, ExportQuery, RegisterCsv, day, refuse_more, word, write_file,
    },
};

use super::{ListQuery, Vendor, VendorSort, VendorView, due_soon_days, read_page, vendor_member};
use crate::{ApiError, AppError, AppState, config::DueSoonWindow, errors, limits::EXPORT_ROWS_MAX};

const HEADER: [&str; 29] = [
    "Name",
    "Service",
    "Status",
    "Tier",
    "Owner",
    "Country",
    "Data shared",
    "Processing role",
    "Last review",
    "Next review",
    "Review state",
    "Inherent risk",
    "Residual risk",
    "Risk treatment",
    "Approved on",
    "Approval conditions",
    "Ended on",
    "Legal entity",
    "Website",
    "Trust page URL",
    "Security page URL",
    "DPA URL",
    "Subprocessors URL",
    "Contract reference",
    "Contract signed on",
    "DPA reference",
    "DPA signed on",
    "Certificate",
    "Certificate expires on",
];

impl Vendor {
    fn cells(&self) -> [String; HEADER.len()] {
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        [
            self.name.clone(),
            self.service.clone(),
            word(self.status),
            word(self.tier),
            self.owner.name_or_not_set().to_owned(),
            // `word` leaves what nobody has stated blank.
            word(&self.country),
            word(self.data_shared),
            word(self.processing_role),
            day(self.last_reviewed_on),
            day(self.next_review_on),
            word(self.review_state),
            word(self.risk.inherent),
            word(self.risk.residual),
            word(self.risk.treatment),
            day(self.approved_on),
            text(&self.approval_conditions),
            day(self.ended_on),
            text(&self.legal_entity),
            text(&self.website),
            text(&self.trust_page_url),
            text(&self.security_page_url),
            text(&self.dpa_url),
            text(&self.subprocessors_url),
            text(&self.contract_reference),
            day(self.contract_signed_on),
            text(&self.dpa_reference),
            day(self.dpa_signed_on),
            text(&self.certificate_name),
            day(self.certificate_expires_on),
        ]
    }
}

#[utoipa::path(
    get, path = "/api/vendors/export", operation_id = "exportVendors",
    params(
        ("search" = Option<String>, Query, description = "As on the list"),
        ("view" = Option<VendorView>, Query, description = "As on the list"),
        ("catalogVendorId" = Option<String>, Query, description = "As on the list"),
        ("status" = Option<String>, Query, description = "As on the list"),
        ("tier" = Option<String>, Query, description = "As on the list"),
        ("owner" = Option<String>, Query, description = "As on the list"),
        ("sort" = inline(Option<VendorSort>), Query, description = "Order of the rows, as on the list"),
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every vendor the list holds under these filters, one row each, as CSV; a reviewer gets only vendors selected in their open engagements", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter the list refuses, or a page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read the vendor register", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 vendors match (`export_too_large`)", body = ApiError),
        (status = 500, description = "Vendors could not be read", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: RawQuery,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member, reader) = vendor_member(&state, &headers).await?;
    let mut query = ExportQuery::read(query)?;
    let separator = query.take("separator")?.unwrap_or_default();
    let query: ListQuery = query.filters()?;
    let due = due_soon_days(window);
    let page = read_page(&mut tx, member, reader, &query, due, EXPORT_ROWS_MAX).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(page.has_more)?;
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        for vendor in &page.vendors {
            file.row(&vendor.cells());
        }
        file.download("vendors")
    })
    .await
}
