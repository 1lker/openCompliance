//! The incident list with its filters as a CSV file.

use axum::{
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use open_compliance_core::{
    file_turns,
    register_csv_export::{
        CsvSeparator, ExportQuery, RegisterCsv, moment, refuse_more, word, write_file,
    },
};

use super::{
    routes::{incident_member, list_filters},
    store::{db_now, list_incidents, load_settings},
    types::{ExerciseFilter, IncidentSort, IncidentSummary},
};
use crate::{ApiError, AppError, AppState, errors, limits::EXPORT_ROWS_MAX, people};

const HEADER: [&str; 23] = [
    "Reference",
    "Title",
    "Description",
    "Kind",
    "Exercise",
    "Severity",
    "State",
    "Owner",
    "Reported by",
    "Detected at (UTC)",
    "Reported at (UTC)",
    "Contained at (UTC)",
    "Resolved at (UTC)",
    "Closed at (UTC)",
    "Affected systems",
    "Open follow-ups",
    "Breach known since (UTC)",
    "Authority notification",
    "Authority deadline (UTC)",
    "Authority notified at (UTC)",
    "People notification",
    "People notified at (UTC)",
    "Next report due (UTC)",
];

impl IncidentSummary {
    fn cells(&self) -> [String; HEADER.len()] {
        let breach = self.breach.as_ref();
        [
            self.reference.clone(),
            self.title.clone(),
            self.description.clone(),
            word(self.kind),
            if self.is_exercise { "yes" } else { "no" }.to_owned(),
            word(self.severity),
            word(self.state),
            self.owner.name_or_not_set().to_owned(),
            self.reporter.name_or_not_set().to_owned(),
            moment(Some(self.detected_at)),
            moment(Some(self.reported_at)),
            moment(self.contained_at),
            moment(self.resolved_at),
            moment(self.closed_at),
            self.affected_systems_count.to_string(),
            self.open_follow_up_count.to_string(),
            moment(breach.and_then(|breach| breach.aware_at)),
            word(breach.map(|breach| breach.authority_notification_decision)),
            moment(breach.and_then(|breach| breach.notification_deadline_at)),
            moment(breach.and_then(|breach| breach.authority_notified_at)),
            word(breach.map(|breach| breach.data_subjects_notification_decision)),
            moment(breach.and_then(|breach| breach.data_subjects_notified_at)),
            moment(self.next_report.as_ref().map(|report| report.due_at)),
        ]
    }
}

#[utoipa::path(
    get, path = "/api/incidents/export", operation_id = "exportIncidents",
    params(
        ("search" = Option<String>, Query, description = "As on the list"),
        ("kind" = Option<String>, Query, description = "As on the list"),
        ("severity" = Option<String>, Query, description = "As on the list"),
        ("state" = Option<String>, Query, description = "As on the list"),
        ("exercises" = Option<ExerciseFilter>, Query, description = "As on the list"),
        ("breachStatus" = Option<String>, Query, description = "As on the list"),
        ("owner" = Option<String>, Query, description = "As on the list"),
        ("engagementId" = Option<String>, Query, description = "As on the list"),
        ("sort" = inline(Option<IncidentSort>), Query, description = "Order of the rows, as on the list"),
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every incident the list holds under these filters, one row each, as CSV; reviewers get only incidents pinned to their open engagements", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter the list refuses, or a page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role or capability not allowed", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 incidents match (`export_too_large`)", body = ApiError),
        (status = 500, description = "Incidents could not be read", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: RawQuery,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member, reader) = incident_member(&state, &headers).await?;
    let mut query = ExportQuery::read(query)?;
    let separator = query.take("separator")?.unwrap_or_default();
    let query = query.filters()?;
    let filters = list_filters(&query, EXPORT_ROWS_MAX)?;
    let now = db_now(&mut tx).await?;
    let settings = load_settings(&mut tx, &member.workspace_id).await?;
    let due_soon_hours = settings.breach_due_soon_hours;
    let (mut incidents, _, _, has_more) =
        list_incidents(&mut tx, &member, reader, &filters, now, due_soon_hours).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(has_more)?;
    people::as_seen_by(member.role, &mut incidents);
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        for incident in &incidents {
            file.row(&incident.cells());
        }
        file.download("incidents")
    })
    .await
}
