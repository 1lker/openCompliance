//! The vulnerability list with its filters as a CSV file, under the headers the scanner import
//! reads.

use axum::{
    Extension,
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use chrono::NaiveDate;
use open_compliance_core::{
    file_turns,
    register_csv_export::{
        CsvSeparator, ExportQuery, RegisterCsv, day, list, moment, refuse_more, word, write_file,
    },
};

use super::{
    due_soon_days, read_page,
    types::{
        Vulnerability, VulnerabilitySeverity, VulnerabilitySort, VulnerabilitySource,
        VulnerabilityStatus, VulnerabilityTimeliness,
    },
    vulnerability_reader,
};
use crate::{ApiError, AppError, AppState, config::DueSoonWindow, errors, limits::EXPORT_ROWS_MAX};

const HEADER: [&str; 24] = [
    "Title",
    "Severity",
    "Status",
    "Timeliness",
    "Owner",
    "Found on",
    "Due on",
    "Closed at (UTC)",
    "Affected scope",
    "Source",
    "Scanner",
    "External key",
    "Severity scale",
    "CVSS score",
    "CVSS vector",
    "References",
    "Known exploited",
    "Known exploited, listed on",
    "CISA list of",
    "EPSS score",
    "CVEs with an EPSS score",
    "EPSS scores of",
    "Description",
    "Updated at (UTC)",
];

/// What the comparison with the CISA list says, so that a row without a date says why.
fn exploited_word(item: &Vulnerability, has_list: bool) -> String {
    if !item.known_exploited.is_empty() {
        "Listed"
    } else if item.cve_ids.is_empty() {
        "No CVE to compare"
    } else if has_list {
        "Not listed"
    } else {
        "Not compared"
    }
    .to_owned()
}

/// The EPSS score as published, or why there is none: an empty cell could be read as zero.
fn likelihood_word(item: &Vulnerability, has_scores: bool, file: &RegisterCsv) -> String {
    match &item.exploit_likelihood {
        Some(scored) => file.decimal(Some(scored.probability)),
        None if item.cve_ids.is_empty() => "No CVE to compare".to_owned(),
        None if has_scores => "No score".to_owned(),
        None => "Not compared".to_owned(),
    }
}

/// How many of its CVEs have a score, since the highest one says nothing about the others.
fn scored_word(item: &Vulnerability, has_scores: bool) -> String {
    if !has_scores || item.cve_ids.is_empty() {
        return String::new();
    }
    let scored = item
        .exploit_likelihood
        .as_ref()
        .map_or(0, |scored| scored.scored_cves);
    format!("{scored} of {}", item.cve_ids.len())
}

/// `list_day` is the day CISA released the list this server compares with, `scores_day` the day of
/// its EPSS scores; none without them.
fn cells(
    item: &Vulnerability,
    list_day: Option<NaiveDate>,
    scores_day: Option<NaiveDate>,
    file: &RegisterCsv,
) -> [String; HEADER.len()] {
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    [
        item.title.clone(),
        word(item.severity),
        word(item.status),
        word(item.timeliness),
        item.owner.name_or_not_set().to_owned(),
        day(Some(item.found_at)),
        day(Some(item.due_date)),
        moment(item.closed_at),
        item.affected_scope
            .as_ref()
            .map(|scope| scope.name.clone())
            .unwrap_or_default(),
        word(item.source),
        text(&item.scanner_name),
        text(&item.external_key),
        word(item.severity_scale),
        file.decimal(item.cvss_score),
        text(&item.cvss_vector),
        list(&item.references),
        exploited_word(item, list_day.is_some()),
        day(item.known_exploited.first().map(|listed| listed.added_on)),
        day(list_day.filter(|_| !item.cve_ids.is_empty())),
        likelihood_word(item, scores_day.is_some(), file),
        scored_word(item, scores_day.is_some()),
        day(scores_day.filter(|_| !item.cve_ids.is_empty())),
        item.description.clone(),
        moment(Some(item.updated_at)),
    ]
}

#[utoipa::path(
    get, path = "/api/vulnerabilities/export", operation_id = "exportVulnerabilities",
    params(
        ("q" = Option<String>, Query, description = "As on the list"),
        ("status" = inline(Option<VulnerabilityStatus>), Query, description = "As on the list"),
        ("severity" = inline(Option<VulnerabilitySeverity>), Query, description = "As on the list"),
        ("source" = inline(Option<VulnerabilitySource>), Query, description = "As on the list"),
        ("timeliness" = inline(Option<VulnerabilityTimeliness>), Query, description = "As on the list"),
        ("scopeId" = Option<String>, Query, description = "As on the list"),
        ("ownerMemberId" = Option<String>, Query, description = "As on the list"),
        ("foundFrom" = Option<chrono::NaiveDate>, Query, description = "As on the list"),
        ("foundTo" = Option<chrono::NaiveDate>, Query, description = "As on the list"),
        ("exploited" = Option<bool>, Query, description = "As on the list"),
        ("sort" = inline(Option<VulnerabilitySort>), Query, description = "Order of the rows, as on the list"),
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every vulnerability the list holds for this member under these filters, one row each, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter the list refuses, or a page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 vulnerabilities match (`export_too_large`)", body = ApiError),
        (status = 500, description = "Vulnerabilities could not be read", body = ApiError),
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
    let (mut tx, member, reader) = vulnerability_reader(&state, &headers).await?;
    let mut query = ExportQuery::read(query)?;
    let separator = query.take("separator")?.unwrap_or_default();
    let query = query.filters()?;
    let due_soon = due_soon_days(window);
    let page = read_page(&mut tx, member, reader, query, due_soon, EXPORT_ROWS_MAX).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(page.has_more)?;
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        let list_day = page.exploited_list.released_at.map(|at| at.date_naive());
        let scores_day = page.likelihood_list.scored_at.map(|at| at.date_naive());
        for item in &page.vulnerabilities {
            file.row(&cells(item, list_day, scores_day, &file));
        }
        file.download("vulnerabilities")
    })
    .await
}
