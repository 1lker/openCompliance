//! The risk register with its filters as a CSV file, under the headers the risk import reads.

use axum::{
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

use super::{
    ProgramRisk, RISK_SCORE_RANGE, RiskLevel, RiskListQuery, RiskRatingFilter, RiskSort,
    RiskStatusFilter, RiskTreatmentFilter, read_page,
};
use crate::{
    ApiError, AppError, AppState, access,
    errors::{self, invalid},
    limits::EXPORT_ROWS_MAX,
};

const HEADER: [&str; 21] = [
    "Title",
    "Risk statement",
    "Owner",
    // Before the ratings: on a draft they are the library's suggestions, not an assessment.
    "Draft",
    "Likelihood",
    "Impact",
    "Rating",
    "Residual likelihood",
    "Residual impact",
    "Residual rating",
    "Treatment",
    "Treatment plan",
    "Status",
    "Acceptance",
    "Annex A controls",
    "Scope",
    "Next review",
    "Last review (UTC)",
    "Closed at (UTC)",
    "Created at (UTC)",
    "Updated at (UTC)",
];

/// One cell of the register's matrix, by the name the page's address gives it.
#[derive(Clone, Copy, PartialEq)]
enum MatrixCell {
    Unassessed,
    Inherent(i16, i16),
    Residual(i16, i16),
}

impl MatrixCell {
    fn parse(raw: &str) -> Option<Self> {
        if raw == "unassessed" {
            return Some(Self::Unassessed);
        }
        let mut parts = raw.split('-');
        let assessment = parts.next()?;
        let mut score = || {
            parts
                .next()?
                .parse()
                .ok()
                .filter(|score| RISK_SCORE_RANGE.contains(score))
        };
        let (likelihood, impact) = (score()?, score()?);
        if parts.next().is_some() {
            return None;
        }
        match assessment {
            "inherent" => Some(Self::Inherent(likelihood, impact)),
            "residual" => Some(Self::Residual(likelihood, impact)),
            _ => None,
        }
    }

    /// Whether the register draws the risk in this cell. Suggested ratings are unassessed.
    fn holds(self, risk: &ProgramRisk) -> bool {
        if risk.suggested {
            return self == Self::Unassessed;
        }
        match self {
            Self::Unassessed => risk.inherent_scores().is_none(),
            Self::Inherent(likelihood, impact) => {
                risk.inherent_scores() == Some((likelihood, impact))
            }
            Self::Residual(likelihood, impact) => {
                risk.residual_scores() == Some((likelihood, impact))
            }
        }
    }
}

/// The score, or on a risk rated before there were scores the one its level stands for.
fn score(score: Option<i16>, level: Option<RiskLevel>) -> Option<i16> {
    score.or(level.map(RiskLevel::score))
}

/// The higher band of a complete assessment.
fn rating(scores: Option<(i16, i16)>) -> String {
    word(scores.map(|(likelihood, impact)| RiskLevel::of_score(likelihood.max(impact))))
}

fn number(score: Option<i16>) -> String {
    score.map(|score| score.to_string()).unwrap_or_default()
}

impl ProgramRisk {
    fn inherent_scores(&self) -> Option<(i16, i16)> {
        score(self.likelihood_score, self.likelihood).zip(score(self.impact_score, self.impact))
    }

    fn residual_scores(&self) -> Option<(i16, i16)> {
        score(self.residual_likelihood_score, self.residual_likelihood)
            .zip(score(self.residual_impact_score, self.residual_impact))
    }

    fn cells(&self) -> [String; HEADER.len()] {
        let treatment = self.treatment.as_ref();
        let review = &self.review;
        [
            self.title.clone(),
            self.risk_statement.clone(),
            self.owner.name_or_not_set().to_owned(),
            if self.draft { "yes" } else { "no" }.to_owned(),
            number(score(self.likelihood_score, self.likelihood)),
            number(score(self.impact_score, self.impact)),
            rating(self.inherent_scores()),
            number(score(
                self.residual_likelihood_score,
                self.residual_likelihood,
            )),
            number(score(self.residual_impact_score, self.residual_impact)),
            rating(self.residual_scores()),
            word(treatment.map(|treatment| treatment.strategy)),
            treatment
                .map(|treatment| treatment.rationale.clone())
                .unwrap_or_default(),
            if self.closure.is_some() {
                "closed"
            } else {
                "open"
            }
            .to_owned(),
            word(self.acceptance.as_ref().map(|acceptance| acceptance.state)),
            list(&self.annex_a_codes),
            list(self.scope_entries.iter().map(|entry| &entry.name)),
            day(review.due_on),
            moment(review.last_review.as_ref().map(|last| last.reviewed_at)),
            moment(self.closure.as_ref().map(|closure| closure.closed_at)),
            moment(Some(self.created_at)),
            moment(Some(self.revised_at)),
        ]
    }
}

#[utoipa::path(
    get, path = "/api/program/risks/export", operation_id = "exportProgramRisks",
    params(
        ("q" = Option<String>, Query, description = "As on the list"),
        ("owner" = Option<String>, Query, description = "As on the list"),
        ("treatment" = inline(Option<RiskTreatmentFilter>), Query, description = "As on the list"),
        ("status" = inline(Option<RiskStatusFilter>), Query, description = "As on the list"),
        ("rating" = inline(Option<RiskRatingFilter>), Query, description = "As on the list"),
        ("sort" = inline(Option<RiskSort>), Query, description = "Order of the rows, as on the list"),
        ("matrix" = Option<String>, Query, description = "Only risks in this cell of the matrix: `unassessed`, or `inherent` or `residual` with a likelihood and an impact from 1 to 5, such as `inherent-4-3`"),
        ("separator" = inline(Option<CsvSeparator>), Query, description = "What stands between the cells: comma (default) or semicolon")
    ),
    responses(
        (status = 200, description = "Every risk the list holds for this member under these filters, one row each, as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "A filter the list refuses, or a page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
        (status = 422, description = "More than 50,000 risks match (`export_too_large`)", body = ApiError),
        (status = 500, description = "Risks could not be read", body = ApiError),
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
    let cell = query
        .take::<String>("matrix")?
        .map(|raw| MatrixCell::parse(&raw).ok_or_else(invalid))
        .transpose()?;
    let query: RiskListQuery = query.filters()?;
    let page = read_page(&state, &mut tx, member, &query, EXPORT_ROWS_MAX).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    refuse_more(page.has_more)?;
    write_file(turn, move || {
        let mut file = RegisterCsv::new(separator, &HEADER);
        for risk in &page.risks {
            if cell.is_none_or(|cell| cell.holds(risk)) {
                file.row(&risk.cells());
            }
        }
        file.download("risks")
    })
    .await
}
