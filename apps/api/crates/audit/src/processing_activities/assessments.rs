//! Both registers read the original version tables. Engagement selections point
//! to immutable versions, never to a vendor, activity or mutable latest pointer.
use super::{
    DPIA_APPROVERS, normalize_ids, payload_digest, store, types::RecordDpia, validate_binding,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::team_open,
    errors::{self, conflict, forbidden, invalid, not_found},
    limits::TEXT_MAX,
    people::{self, NamesPeople, PersonRef, person_json},
    validation::{positive_id, text},
};
use axum::{
    Json,
    extract::{Query, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

mod write;

#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Dpia,
    Transfer,
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Dpia => "dpia",
            Self::Transfer => "transfer",
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum Rating {
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SubjectRisk {
    harm: String,
    likelihood: Rating,
    severity: Rating,
    measures: String,
    risk_ids: Vec<String>,
    control_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Workflow {
    Draft,
    InReview,
    Approved,
    NeedsUpdate,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssessmentFields {
    description: String,
    owner_id: String,
    approver_id: Option<String>,
    status: Workflow,
    review_date: Option<NaiveDate>,
    approval_date: Option<NaiveDate>,
    #[serde(default)]
    single_operator: bool,
    purposes: Option<String>,
    necessity: Option<String>,
    measures: Option<String>,
    #[serde(default)]
    risk_ids: Vec<String>,
    #[serde(default)]
    harms: Vec<SubjectRisk>,
    dpo_advice: Option<String>,
    subject_views: Option<String>,
    prior_consultation: Option<bool>,
    residual_risk: Option<String>,
    outcome: Option<String>,
    exporter: Option<String>,
    importer: Option<String>,
    destination: Option<String>,
    mechanism: Option<String>,
    categories: Option<String>,
    law: Option<String>,
    technical: Option<String>,
    contractual: Option<String>,
    organisational: Option<String>,
    conclusion: Option<String>,
}

/// The fields of a DPIA that `recorder` saved for another person's approval. `texts` are the
/// description, the necessity, the measures and the residual risk.
pub(super) fn waiting_dpia_fields(
    recorder: &str,
    input: &RecordDpia,
    texts: [&str; 4],
    dpo_advice: Option<&str>,
    risk_ids: &[i64],
) -> serde_json::Value {
    let [description, necessity, measures, residual_risk] = texts;
    serde_json::json!({
        "description": description,
        "ownerId": recorder,
        "approverId": input.approver_member_id,
        "status": Workflow::InReview,
        "necessity": necessity,
        "measures": measures,
        "residualRisk": residual_risk,
        "dpoAdvice": dpo_advice,
        "riskIds": risk_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "outcome": input.decision,
    })
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentFilter {
    kind: Kind,
    id: Option<String>,
    activity: Option<String>,
    vendor: Option<String>,
    engagement: Option<String>,
    page: Option<u32>,
    history: Option<bool>,
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentVersion {
    id: String,
    version: i32,
    activity_ids: Vec<String>,
    vendor_id: Option<String>,
    #[sqlx(json)]
    fields: AssessmentFields,
    #[sqlx(json)]
    owner: PersonRef,
    #[sqlx(json(nullable))]
    approver: Option<PersonRef>,
    /// Who recorded this version. On an approval by the named person that is the approver.
    #[sqlx(json)]
    recorded_by: PersonRef,
    /// Who submitted the version that the approver approved.
    #[sqlx(json(nullable))]
    submitted_by: Option<PersonRef>,
    /// When they submitted it.
    submitted_at: Option<DateTime<Utc>>,
    /// The version waits for its approver and carries no decision yet.
    awaiting_approval: bool,
    recorded_at: DateTime<Utc>,
    legacy: bool,
    superseded: bool,
    selections: Vec<String>,
}

impl NamesPeople for AssessmentVersion {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner, &mut self.recorded_by];
        people.extend(self.approver.as_mut());
        people.extend(self.submitted_by.as_mut());
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentPage {
    records: Vec<AssessmentVersion>,
    has_more: bool,
}

#[utoipa::path(get,path="/api/privacy-assessments",operation_id="listPrivacyAssessments",
params(AssessmentFilter),responses((status=200,body=AssessmentPage,description="Current or explicitly selected assessment versions"),(status=404,body=ApiError,description="Unavailable assessment")))]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AssessmentFilter>,
) -> Result<Json<AssessmentPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = q.id.as_deref().map(positive_id).transpose()?;
    let activity = q.activity.as_deref().map(positive_id).transpose()?;
    let vendor = q.vendor.as_deref().map(positive_id).transpose()?;
    // An activity's own assessments come before those that only cover it too, so its DPIA is on the first page.
    let sql = format!(
        r#"WITH scoped AS (
 SELECT a.*, ARRAY_REMOVE(ARRAY[a.activity_id] || ARRAY(
    SELECT x.activity_id FROM dpia_additional_activities x
    WHERE a.kind='dpia' AND (x.workspace_id,x.dpia_id)=(a.workspace_id,a.id) ORDER BY x.activity_id
 ),NULL) AS links,
 ARRAY(SELECT s.engagement_id FROM audit_engagement_assessments s
    JOIN audit_engagements e ON (e.workspace_id,e.id)=(s.workspace_id,s.engagement_id)
    WHERE s.workspace_id=a.workspace_id AND
        CASE WHEN a.kind='dpia' THEN s.dpia_id ELSE s.transfer_id END=a.id
    AND ($2 OR ({open} AND EXISTS(SELECT FROM audit_engagement_reviewers r
      WHERE (r.workspace_id,r.engagement_id,r.member_id)=(e.workspace_id,e.id,$3)
        AND r.removed_at IS NULL)))) AS selections
 FROM privacy_assessment_versions a WHERE a.workspace_id=$1 AND kind=$4 AND ($5::bigint IS NULL OR a.id=$5)
 )
 SELECT a.id::text,version,links::text[] AS activity_ids,vendor_id::text, fields,
 {owner} AS owner, {approver} AS approver, {recorded_by} AS recorded_by, {submitted_by} AS submitted_by,
 submitted_at, awaiting_approval AND NOT superseded AND (vendor_id IS NULL OR EXISTS(
    SELECT FROM vendor_current v WHERE v.workspace_id=a.workspace_id AND v.vendor_id=a.vendor_id
      AND v.status<>'ended')) AS awaiting_approval,
 recorded_at,legacy,superseded AND $2 AS superseded,selections
 FROM scoped a WHERE ($2 OR cardinality(selections)>0)
 AND ($6::bigint IS NULL OR $6=ANY(links)) AND ($7::bigint IS NULL OR vendor_id=$7)
 AND ($8::text IS NULL OR $8=ANY(selections))
 AND (NOT $2 OR NOT superseded OR $9 OR $5 IS NOT NULL OR $8 IS NOT NULL)
 ORDER BY (a.activity_id=$6) DESC, a.id::bigint DESC LIMIT 26 OFFSET $10"#,
        open = team_open!(e),
        owner = person_json("a.workspace_id", "(a.fields->>'ownerId')"),
        approver = person_json("a.workspace_id", "(a.fields->>'approverId')"),
        recorded_by = person_json("a.workspace_id", "a.recorded_by_member_id"),
        submitted_by = person_json("a.workspace_id", "a.submitted_by_member_id")
    );
    let mut records = sqlx::query_as::<_, AssessmentVersion>(sqlx::AssertSqlSafe(sql))
        .bind(&member.workspace_id)
        .bind(member.is_operator())
        .bind(&member.member_id)
        .bind(q.kind.name())
        .bind(id)
        .bind(activity)
        .bind(vendor)
        .bind(q.engagement)
        .bind(q.history.unwrap_or(false))
        .bind(i64::from(q.page.unwrap_or(1).saturating_sub(1)) * 25)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if id.is_some() && records.is_empty() {
        return Err(not_found());
    }
    let has_more = records.len() > 25;
    records.truncate(25);
    people::as_seen_by(member.role, &mut records);
    Ok(Json(AssessmentPage { records, has_more }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssessmentSelection {
    workspace_id: String,
    member_id: String,
    kind: Kind,
    id: String,
    engagement_id: String,
    selected: bool,
}

#[utoipa::path(put,path="/api/privacy-assessments/selection",operation_id="selectPrivacyAssessment",
request_body=AssessmentSelection,responses((status=200,body=bool,description="Selection saved"),(status=404,body=ApiError,description="Unavailable version or engagement")))]
pub async fn select(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AssessmentSelection>, JsonRejection>,
) -> Result<Json<bool>, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    super::validate_actor(&m, &input.workspace_id, &input.member_id)?;
    let id = positive_id(&input.id)?;
    let (revoked, completed) =
        store::require_engagement_in_scope(&mut tx, &m, &input.engagement_id, true).await?;
    if revoked.is_some() || completed.is_some() {
        return Err(conflict(ErrorCode::EngagementClosed));
    }
    let column = match input.kind {
        Kind::Dpia => "dpia_id",
        Kind::Transfer => "transfer_id",
    };
    let workspace = &m.workspace_id;
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM privacy_assessment_versions WHERE workspace_id=$1 AND kind=$2 AND id=$3",
    )
    .bind(workspace)
    .bind(input.kind.name())
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let sql = if input.selected {
        format!(
        "INSERT INTO audit_engagement_assessments (workspace_id,engagement_id,{column},selected_by)
          VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING"
        )
    } else {
        format!(
            "DELETE FROM audit_engagement_assessments WHERE workspace_id=$1 AND engagement_id=$2 AND {column}=$3"
        )
    };
    let query = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(&input.engagement_id)
        .bind(id);
    let query = if input.selected {
        query.bind(&m.member_id)
    } else {
        query
    };
    let changed = query
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .rows_affected();
    if changed > 0 {
        let event = if input.selected {
            "audit_privacy_assessment_selected"
        } else {
            "audit_privacy_assessment_withdrawn"
        };
        sqlx::query(
            "INSERT INTO access_events
                (workspace_id, member_id, kind, audit_engagement_id, audit_item_id, privacy_assessment_kind)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace)
        .bind(&m.member_id)
        .bind(event)
        .bind(&input.engagement_id)
        .bind(&input.id)
        .bind(input.kind.name())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(input.selected))
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveAssessment {
    workspace_id: String,
    member_id: String,
    request_id: String,
    kind: Kind,
    previous_id: Option<String>,
    activity_ids: Vec<String>,
    vendor_id: Option<String>,
    vendor_revision: Option<i32>,
    fields: AssessmentFields,
}

#[utoipa::path(post,path="/api/privacy-assessments",operation_id="savePrivacyAssessment",request_body=SaveAssessment,
responses((status=200,body=String,description="Saved assessment version"),(status=404,body=ApiError,description="Unavailable linked record"),(status=409,body=ApiError,description="Version or screening changed")))]
pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SaveAssessment>, JsonRejection>,
) -> Result<Json<String>, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(&m, &input.workspace_id, &input.member_id, &input.request_id)?;
    let id = write::append(&mut tx, &m, input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(id.to_string()))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AssessmentOption {
    id: String,
    name: String,
    revision: i32,
}
#[derive(Serialize, ToSchema)]
pub struct AssessmentOptions {
    /// Latest version by primary activity. Additional links never start a version chain.
    #[serde(rename = "primaryDpias")]
    primary_dpias: std::collections::BTreeMap<String, String>,
    risks: Vec<AssessmentOption>,
    controls: Vec<AssessmentOption>,
    activities: Vec<AssessmentOption>,
    vendors: Vec<AssessmentOption>,
    engagements: Vec<AssessmentOption>,
    destinations: Vec<&'static str>,
}

#[utoipa::path(get,path="/api/privacy-assessments/options",operation_id="privacyAssessmentOptions",
responses((status=200,body=AssessmentOptions,description="Workspace links available to assessment writers")))]
pub async fn options(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AssessmentOptions>, AppError> {
    let (mut tx, m) = access::guard(&state, &headers).await?;
    let activities = sqlx::query_as(
        "SELECT DISTINCT ON (activity_id) activity_id::text AS id,name,revision FROM
          processing_activity_revisions WHERE workspace_id=$1 ORDER BY activity_id,revision DESC",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let vendors = sqlx::query_as(
        "SELECT vendor_id::text AS id,name,revision FROM vendor_current WHERE workspace_id=$1 AND
          status <> 'ended' ORDER BY name",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let engagements = sqlx::query_as(
        "SELECT id,title AS name,1 AS revision FROM audit_engagements WHERE workspace_id=$1 AND
          revoked_at IS NULL AND completed_at IS NULL ORDER BY title",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let risks = sqlx::query_as(
        "SELECT DISTINCT ON (risk_id) risk_id::text AS id,title AS name,revision
        FROM program_risk_snapshots WHERE workspace_id=$1 ORDER BY risk_id,revision DESC",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let controls = sqlx::query_as(
        "SELECT c.id::text AS id,COALESCE(r.definition->>'title',c.title) AS name,COALESCE(r.revision,
          1) AS revision
        FROM program_controls c LEFT JOIN LATERAL (SELECT definition,revision FROM program_control_revisions
          WHERE workspace_id=c.workspace_id AND control_id=c.id ORDER BY revision DESC LIMIT 1) r ON TRUE
        WHERE c.workspace_id=$1 ORDER BY name",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await.map_err(errors::database_unavailable)?;
    let primary_dpias = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT ON (d.activity_id) d.activity_id::text, d.id::text
         FROM processing_activity_dpias d WHERE workspace_id=$1 ORDER BY d.activity_id, d.version DESC",
    )
    .bind(&m.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    Ok(Json(AssessmentOptions {
        primary_dpias,
        risks,
        controls,
        activities,
        vendors,
        engagements,
        destinations: crate::vendors::transfers::DESTINATIONS
            .split_ascii_whitespace()
            .collect(),
    }))
}
