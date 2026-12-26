//! The control register with its filters as a CSV file, under the headers the control list import
//! reads.

use axum::{
    Extension,
    extract::{RawQuery, State},
    http::HeaderMap,
    response::Response,
};
use open_compliance_core::{
    file_turns,
    register_csv_export::{
        CsvSeparator, ExportQuery, RegisterCsv, day, list, moment, refuse_more, word, write_file,
    },
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{
    Applicability, Control, ControlListQuery, ControlSort, ReviewFilter, ReviewState,
    due_soon_days,
    evidence_schedule::{CadenceFilter, FreshnessState},
    health::ControlHealthState,
    read_page,
    starter_controls::library::ReviewInterval,
};
use crate::{
    ApiError, AppError, AppState, access, config::DueSoonWindow, errors, limits::EXPORT_ROWS_MAX,
};

const HEADER: [&str; 20] = [
    "Title",
    "Objective",
    "Scope",
    "Review interval",
    "Requirements",
    "Frameworks",
    "Owner",
    "Applicability",
    "Applicability rationale",
    "Health",
    "Evidence state",
    "Evidence type",
    "Next review",
    "Review state",
    "Latest check",
    "Latest check result",
    "Latest check at (UTC)",
    "External code",
    "Retired at (UTC)",
    "Updated at (UTC)",
];

/// The groups the register shows controls in, by what they ask for.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HealthGroup {
    CheckFailed,
    NeedsAttention,
    ReviewOverdue,
    NoEvidence,
    Current,
    Excluded,
}

impl HealthGroup {
    /// The one group a control sits in, the first that matches from the top. The web's
    /// `controlSection` groups the same way.
    fn of(control: &Control) -> Self {
        use ControlHealthState as Health;
        let health = control.health.as_ref().map(|health| health.state);
        if control.retirement.is_some()
            || control.definition.applicability == Applicability::Excluded
        {
            return Self::Excluded;
        }
        match health {
            Some(Health::Excluded | Health::Retired) => Self::Excluded,
            Some(Health::CheckFailed) => Self::CheckFailed,
            Some(
                Health::CheckInsufficient
                | Health::RequiredItemsMissing
                | Health::Stale
                | Health::SourceDisconnected
                | Health::NeedsWork,
            ) => Self::NeedsAttention,
            _ if control.review_state == Some(ReviewState::Overdue) => Self::ReviewOverdue,
            Some(Health::Current | Health::DueSoon) => Self::Current,
            Some(Health::NeverProvided) | None => Self::NoEvidence,
        }
    }
}

/// The interval as the import names it, or in months when it has no name there.
fn interval(months: Option<i32>) -> String {
    let Some(months) = months else {
        return String::new();
    };
    [
        ReviewInterval::Monthly,
        ReviewInterval::Quarterly,
        ReviewInterval::HalfYearly,
        ReviewInterval::Yearly,
    ]
    .into_iter()
    .find(|interval| i64::from(interval.months()) == i64::from(months))
    .map_or_else(|| format!("{months} months"), word)
}

impl Control {
    fn cells(&self) -> [String; HEADER.len()] {
        let definition = &self.definition;
        let check = self.latest_check.as_ref();
        [
            definition.title.clone(),
            definition.objective.clone(),
            definition.scope.clone(),
            interval(self.review_interval_months),
            list(&self.requirement_refs),
            list(self.frameworks.iter().map(|framework| &framework.name)),
            self.owner.name_or_not_set().to_owned(),
            word(definition.applicability),
            definition
                .applicability_rationale
                .clone()
                .unwrap_or_default(),
            word(self.health.as_ref().map(|health| health.state)),
            word(self.freshness.as_ref().map(|freshness| freshness.state)),
            word(definition.evidence.evidence_cadence),
            day(self.review_due_on),
            word(self.review_state),
            check
                .map(|check| check.check_title.clone())
                .unwrap_or_default(),
            word(check.map(|check| check.result)),
            moment(check.map(|check| check.checked_at)),
            self.external_code.clone().unwrap_or_default(),
            moment(
                self.retirement
                    .as_ref()
                    .map(|retirement| retirement.retired_at),
            ),
            moment(Some(self.revised_at)),
        ]
    }
}

#[utoipa::path(
    get, path = "/api/controls/export", operation_id = "exportControls",
    params(
        ("q" = Option<String>, Query, description = "As on the list"),
        ("applicability" = inline(Option<Applicability>), Query, description = "As on the list"),
        ("evidenceCadence" = inline(Option<CadenceFilter>), Query, description = "As on the list"),
        ("freshness" = inline(Option<FreshnessState>), Query, description = "As on the list"),
        ("framework" = Option<String>, Query, description = "As on the list"),
        ("owner" = Option<String>, Query, description = "As on the list"),
        ("review" = inline(Option<ReviewFilter>), Query, description = "As on the list"),
        ("sort" = inline(Option<ControlSort>), Query, description = "Order of the rows, as on the list"),
        ("includeRetired" = Option<bool>, Query, description = "As on the list"),
        ("health" = inline(Option<HealthGroup>), Query, description = "Only controls the register shows in this group"),
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every control the list holds under these filters, one row each, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter the list refuses, or a page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 controls match (`export_too_large`)", body = ApiError),
        (status = 500, description = "Controls could not be read", body = ApiError),
        (status = 503, description = "Other downloads are being put together (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: RawQuery,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut query = ExportQuery::read(query)?;
    let separator = query.take("separator")?.unwrap_or_default();
    let group: Option<HealthGroup> = query.take("health")?;
    let query: ControlListQuery = query.filters()?;
    let due_soon = due_soon_days(window);
    let page = read_page(&mut tx, member, &query, due_soon, EXPORT_ROWS_MAX).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(page.has_more)?;
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        for control in &page.controls {
            if group.is_none_or(|group| HealthGroup::of(control) == group) {
                file.row(&control.cells());
            }
        }
        file.download("controls")
    })
    .await
}
