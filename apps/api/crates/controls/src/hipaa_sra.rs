//! HIPAA Security Rule risk assessment (45 CFR 164.308(a)(1)(ii)(A)): each safeguard of the
//! compiled-in catalogue answered, each threat rated, and an applicable threat linked to a risk of
//! the workspace's register. An assessment keeps numbered versions; only the newest one takes
//! answers, and only until it is completed.

pub mod catalogue;
mod export;
mod store;
#[cfg(test)]
mod tests;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, access,
    errors::{database_unavailable, invalid, not_found},
    people::{self, NamesPeople, PersonRef},
    validation::positive_id,
};
pub use catalogue::HipaaSraCatalogue;
use open_compliance_core::register_csv_export::CsvDownloadQuery;

/// Keeps a field that was left out apart from one sent as `null`.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// What a safeguard's answer says about it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SafeguardStatus {
    Implemented,
    Partial,
    NotImplemented,
    NotApplicable,
}

/// An open version takes answers; a completed one is frozen.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AssessmentVersionState {
    Open,
    Completed,
}

#[derive(Clone, Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct VersionSummary {
    version: i32,
    state: AssessmentVersionState,
    opened_at: DateTime<Utc>,
    #[sqlx(json)]
    opened_by: PersonRef,
    #[schema(required = true)]
    completed_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    completed_by: Option<PersonRef>,
    safeguards_answered: i64,
    safeguards_total: i64,
    threats_total: i64,
    threats_rated: i64,
    threats_applicable: i64,
    /// Applicable threats the risk register bands high: a likelihood or an impact of 4 or 5.
    high_risks: i64,
    /// Rated threats linked to a risk of the register.
    linked_risks: i64,
}

impl NamesPeople for VersionSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.opened_by];
        people.extend(self.completed_by.as_mut());
        people
    }
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentSummary {
    id: String,
    title: String,
    created_at: DateTime<Utc>,
    #[sqlx(json)]
    created_by: PersonRef,
    /// The newest version.
    #[sqlx(flatten)]
    current_version: VersionSummary,
}

impl NamesPeople for AssessmentSummary {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.created_by];
        people.extend(self.current_version.people());
        people
    }
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct SafeguardAnswer {
    safeguard_id: String,
    status: SafeguardStatus,
    note: String,
    answered_at: DateTime<Utc>,
    #[sqlx(json)]
    answered_by: PersonRef,
}

#[derive(Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRating {
    threat_key: String,
    applicable: bool,
    /// 1 to 5; set whenever the threat is applicable.
    #[schema(required = true, minimum = 1, maximum = 5)]
    likelihood: Option<i16>,
    /// 1 to 5; set whenever the threat is applicable.
    #[schema(required = true, minimum = 1, maximum = 5)]
    impact: Option<i16>,
    note: String,
    /// The register risk that treats this threat.
    #[schema(required = true)]
    risk_id: Option<String>,
    rated_at: DateTime<Utc>,
    #[sqlx(json)]
    rated_by: PersonRef,
}

/// One version of an assessment with its answers and ratings, and every version's summary.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    id: String,
    title: String,
    created_at: DateTime<Utc>,
    created_by: PersonRef,
    /// Every version, newest first.
    versions: Vec<VersionSummary>,
    /// The version the answers and ratings below belong to.
    version: VersionSummary,
    /// Answered safeguards only, in catalogue order.
    safeguards: Vec<SafeguardAnswer>,
    /// Rated threats only, in catalogue order.
    threats: Vec<ThreatRating>,
}

impl NamesPeople for SafeguardAnswer {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.answered_by]
    }
}

impl NamesPeople for ThreatRating {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.rated_by]
    }
}

impl NamesPeople for Assessment {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.created_by];
        people.extend(self.versions.iter_mut().flat_map(NamesPeople::people));
        people.extend(self.version.people());
        people.extend(self.safeguards.iter_mut().flat_map(NamesPeople::people));
        people.extend(self.threats.iter_mut().flat_map(NamesPeople::people));
        people
    }
}

#[derive(Serialize, ToSchema)]
pub struct HipaaSraAssessmentList {
    /// Newest first.
    assessments: Vec<AssessmentSummary>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateHipaaSraAssessment {
    /// Up to 160 characters after trimming.
    #[schema(max_length = 160)]
    title: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerHipaaSafeguard {
    status: SafeguardStatus,
    /// Up to 2,000 characters after trimming; may be empty.
    #[serde(default)]
    #[schema(max_length = 2000)]
    note: String,
    /// `answeredAt` of the answer that was read, or null when there was none; required.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<DateTime<Utc>>, required = true)]
    expected_updated_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateHipaaThreat {
    applicable: bool,
    /// 1 to 5; required when applicable.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    likelihood: Option<i16>,
    /// 1 to 5; required when applicable.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 5)]
    impact: Option<i16>,
    /// Up to 2,000 characters after trimming; may be empty.
    #[serde(default)]
    #[schema(max_length = 2000)]
    note: String,
    /// `ratedAt` of the rating that was read, or null when there was none; required.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<DateTime<Utc>>, required = true)]
    expected_updated_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkHipaaThreatRisk {
    /// A risk of this workspace's register.
    risk_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompleteHipaaSraVersion {}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartHipaaSraVersion {
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
}

fn assessment_id(id: &str) -> Result<i64, AppError> {
    positive_id(id)
}

/// A version number from the path; one no assessment can have reads as missing.
fn version_number(version: &str) -> Result<i32, AppError> {
    i32::try_from(positive_id(version)?).map_err(|_| not_found())
}

fn status(created: bool) -> StatusCode {
    if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

fn as_seen_by<T: NamesPeople>(member: &access::Member, record: &mut T) {
    people::as_seen_by(member.role, std::iter::once(record));
}

#[utoipa::path(
    get,
    path = "/api/hipaa-sra/catalogue",
    operation_id = "readHipaaSraCatalogue",
    responses(
        (status = 200, description = "The Security Rule safeguards and the threats weighed against them", body = HipaaSraCatalogue),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Catalogue unavailable", body = ApiError)
    )
)]
pub async fn read_catalogue(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<&'static HipaaSraCatalogue>, AppError> {
    let (tx, _) = access::guard(&state, &headers).await?;
    let catalogue = catalogue::shipped()?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(catalogue))
}

#[utoipa::path(
    get,
    path = "/api/hipaa-sra/assessments",
    operation_id = "listHipaaSraAssessments",
    responses(
        (status = 200, description = "Every assessment with its newest version, newest first", body = HipaaSraAssessmentList),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Assessments unavailable", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<HipaaSraAssessmentList>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut assessments = store::list(&mut tx, &member).await?;
    people::as_seen_by(member.role, &mut assessments);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(HipaaSraAssessmentList { assessments }))
}

#[utoipa::path(
    post,
    path = "/api/hipaa-sra/assessments",
    operation_id = "createHipaaSraAssessment",
    request_body = CreateHipaaSraAssessment,
    responses(
        (status = 200, description = "Request replayed: the assessment it created", body = Assessment),
        (status = 201, description = "Assessment created with version 1 open", body = Assessment),
        (status = 400, description = "Invalid title or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 409, description = "Request ID already used for another title (request_id_reused)", body = ApiError),
        (status = 500, description = "Assessment could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateHipaaSraAssessment>, JsonRejection>,
) -> Result<(StatusCode, Json<Assessment>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let (created, mut assessment) = store::create(&mut tx, &member, &input).await?;
    as_seen_by(&member, &mut assessment);
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status(created), Json(assessment)))
}

#[utoipa::path(
    get,
    path = "/api/hipaa-sra/assessments/{id}",
    operation_id = "readHipaaSraAssessment",
    params(("id" = String, Path, description = "Assessment ID")),
    responses(
        (status = 200, description = "The newest version of the assessment", body = Assessment),
        (status = 400, description = "Invalid assessment ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment unavailable", body = ApiError),
        (status = 500, description = "Assessment unavailable", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Assessment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = assessment_id(&id)?;
    let mut assessment = store::read(&mut tx, &member, id, None).await?;
    as_seen_by(&member, &mut assessment);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(assessment))
}

#[utoipa::path(
    get,
    path = "/api/hipaa-sra/assessments/{id}/versions/{version}",
    operation_id = "readHipaaSraAssessmentVersion",
    params(
        ("id" = String, Path, description = "Assessment ID"),
        ("version" = String, Path, description = "Version number")
    ),
    responses(
        (status = 200, description = "That version of the assessment", body = Assessment),
        (status = 400, description = "Invalid assessment ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment or version unavailable", body = ApiError),
        (status = 500, description = "Assessment unavailable", body = ApiError)
    )
)]
pub async fn read_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, version)): Path<(String, String)>,
) -> Result<Json<Assessment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = assessment_id(&id)?;
    let version = version_number(&version)?;
    let mut assessment = store::read(&mut tx, &member, id, Some(version)).await?;
    as_seen_by(&member, &mut assessment);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(assessment))
}

#[utoipa::path(
    put,
    path = "/api/hipaa-sra/assessments/{id}/safeguards/{safeguardId}",
    operation_id = "answerHipaaSraSafeguard",
    params(
        ("id" = String, Path, description = "Assessment ID"),
        ("safeguardId" = String, Path, description = "Safeguard reference, such as 164.312(a)(2)(iv)")
    ),
    request_body = AnswerHipaaSafeguard,
    responses(
        (status = 200, description = "Answer recorded on the open version", body = SafeguardAnswer),
        (status = 400, description = "Invalid status or note, or no version named (expected_updated_at_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment or safeguard unavailable", body = ApiError),
        (status = 409, description = "The newest version is completed (assessment_version_completed), or the answer changed since it was read (revision_changed)", body = ApiError),
        (status = 500, description = "Answer could not be stored", body = ApiError)
    )
)]
pub async fn answer_safeguard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, safeguard_id)): Path<(String, String)>,
    payload: Result<Json<AnswerHipaaSafeguard>, JsonRejection>,
) -> Result<Json<SafeguardAnswer>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let id = assessment_id(&id)?;
    let mut answer = store::answer(&mut tx, &member, id, &safeguard_id, &input).await?;
    as_seen_by(&member, &mut answer);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(answer))
}

#[utoipa::path(
    put,
    path = "/api/hipaa-sra/assessments/{id}/threats/{threatKey}",
    operation_id = "rateHipaaSraThreat",
    params(
        ("id" = String, Path, description = "Assessment ID"),
        ("threatKey" = String, Path, description = "Threat key from the catalogue")
    ),
    request_body = RateHipaaThreat,
    responses(
        (status = 200, description = "Rating recorded on the open version; a linked risk stays linked", body = ThreatRating),
        (status = 400, description = "Invalid rating, an applicable threat without likelihood and impact, or no version named (expected_updated_at_required)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment or threat unavailable", body = ApiError),
        (status = 409, description = "The newest version is completed (assessment_version_completed), or the rating changed since it was read (revision_changed)", body = ApiError),
        (status = 500, description = "Rating could not be stored", body = ApiError)
    )
)]
pub async fn rate_threat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, threat_key)): Path<(String, String)>,
    payload: Result<Json<RateHipaaThreat>, JsonRejection>,
) -> Result<Json<ThreatRating>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let id = assessment_id(&id)?;
    let mut rating = store::rate(&mut tx, &member, id, &threat_key, &input).await?;
    as_seen_by(&member, &mut rating);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(rating))
}

#[utoipa::path(
    put,
    path = "/api/hipaa-sra/assessments/{id}/threats/{threatKey}/risk",
    operation_id = "linkHipaaSraThreatRisk",
    params(
        ("id" = String, Path, description = "Assessment ID"),
        ("threatKey" = String, Path, description = "Threat key from the catalogue")
    ),
    request_body = LinkHipaaThreatRisk,
    responses(
        (status = 200, description = "The threat's rating with the linked risk", body = ThreatRating),
        (status = 400, description = "Invalid risk ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment, threat or risk unavailable", body = ApiError),
        (status = 409, description = "The newest version is completed (assessment_version_completed), the threat is not rated applicable (threat_not_applicable), or it already has another linked risk (threat_already_linked)", body = ApiError),
        (status = 500, description = "Link could not be stored", body = ApiError)
    )
)]
pub async fn link_risk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, threat_key)): Path<(String, String)>,
    payload: Result<Json<LinkHipaaThreatRisk>, JsonRejection>,
) -> Result<Json<ThreatRating>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let id = assessment_id(&id)?;
    let mut rating = store::link(&mut tx, &member, id, &threat_key, &input).await?;
    as_seen_by(&member, &mut rating);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(rating))
}

#[utoipa::path(
    post,
    path = "/api/hipaa-sra/assessments/{id}/complete",
    operation_id = "completeHipaaSraAssessmentVersion",
    params(("id" = String, Path, description = "Assessment ID")),
    request_body = CompleteHipaaSraVersion,
    responses(
        (status = 200, description = "The newest version completed and frozen, gaps and all", body = Assessment),
        (status = 400, description = "Invalid assessment ID or body", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment unavailable", body = ApiError),
        (status = 409, description = "The newest version is already completed (assessment_version_completed)", body = ApiError),
        (status = 500, description = "Version could not be completed", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<CompleteHipaaSraVersion>, JsonRejection>,
) -> Result<Json<Assessment>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(CompleteHipaaSraVersion {}) = payload.map_err(|_| invalid())?;
    let id = assessment_id(&id)?;
    let mut assessment = store::complete(&mut tx, &member, id).await?;
    as_seen_by(&member, &mut assessment);
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(assessment))
}

#[utoipa::path(
    post,
    path = "/api/hipaa-sra/assessments/{id}/versions",
    operation_id = "startHipaaSraAssessmentVersion",
    params(("id" = String, Path, description = "Assessment ID")),
    request_body = StartHipaaSraVersion,
    responses(
        (status = 200, description = "Request replayed: the version it started", body = Assessment),
        (status = 201, description = "A new open version with every answer and rating of the completed one copied", body = Assessment),
        (status = 400, description = "Invalid assessment ID or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment unavailable", body = ApiError),
        (status = 409, description = "The newest version is still open (assessment_version_open), or the request ID was used for another assessment (request_id_reused)", body = ApiError),
        (status = 500, description = "Version could not be started", body = ApiError)
    )
)]
pub async fn start_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<StartHipaaSraVersion>, JsonRejection>,
) -> Result<(StatusCode, Json<Assessment>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let id = assessment_id(&id)?;
    let (created, mut assessment) = store::start_version(&mut tx, &member, id, &input).await?;
    as_seen_by(&member, &mut assessment);
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status(created), Json(assessment)))
}

#[utoipa::path(
    get,
    path = "/api/hipaa-sra/assessments/{id}/versions/{version}/export",
    operation_id = "exportHipaaSraAssessmentVersion",
    params(
        ("id" = String, Path, description = "Assessment ID"),
        ("version" = String, Path, description = "Version number"),
        CsvDownloadQuery
    ),
    responses(
        (status = 200, description = "Every safeguard, then every threat, of that version as CSV", body = String, content_type = "text/csv"),
        (status = 400, description = "Invalid assessment ID or version", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Assessment or version unavailable", body = ApiError),
        (status = 500, description = "Export could not be made", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, version)): Path<(String, String)>,
    query: Result<Query<CsvDownloadQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = assessment_id(&id)?;
    let version = version_number(&version)?;
    let Query(query) = query.map_err(|_| crate::errors::invalid())?;
    let (name, bytes) = store::export(&mut tx, &member, id, version, query.separator).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(open_compliance_core::attachment::response(
        "text/csv; charset=utf-8",
        &name,
        bytes,
    ))
}
