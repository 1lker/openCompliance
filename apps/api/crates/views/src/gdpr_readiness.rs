//! GDPR overview read model (`GET /api/gdpr/readiness`).
//!
//! The overview of a GDPR framework page: the pack's readiness figure, read through
//! `framework_packs::readiness::compute_for_pack` so it matches Frameworks and Home, beside the
//! state of the records the regulation itself asks for. Each register keeps its own counts and
//! this view reads them through the register's own functions (records of processing, data subject
//! requests, personal data breaches) or one count query (processors and transfers), so a tile here
//! and the register it opens always agree. It counts, it never scores, and it does not decide
//! whether the organisation complies with the law.

use axum::{
    Extension, Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_audit::{
    audit_engagement,
    data_subject_requests::{self as dsr, types::DsrQueueCounts},
    gdpr_profile::{self, GdprProfile},
    incidents::{self, types::IncidentRegisterSummary},
    processing_activities::{self as processing, types::ProcessingRegisterSummary},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, access,
    access::Member,
    config::DueSoonWindow,
    control_register::TODAY_UTC,
    errors::{database_unavailable, invalid},
    framework_packs::{
        Origin,
        readiness::{self as pack_readiness, ReadinessFigure},
    },
};

/// The shipped GDPR packs this overview serves, as `(framework, edition)`.
const GDPR_PACKS: [(&str, &str); 2] = [
    ("eu-gdpr", "2016-679"),
    ("uk-gdpr", "2016-679-uk-2026-09-30"),
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GdprReadinessQuery {
    framework: Option<String>,
}

/// The pack's headline figure, as Frameworks shows it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprPackReadiness {
    pub as_of: DateTime<Utc>,
    pub judged_on: NaiveDate,
    pub figure: ReadinessFigure,
    /// Mapped controls with no evidence item, check or evidence defined.
    pub evidence_not_defined_count: i64,
}

/// Data subject requests by deadline, from the register's own queue counts.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprRequestSummary {
    pub total: i64,
    pub open: i64,
    pub due_soon: i64,
    /// Open requests past their statutory deadline on today's UTC date.
    pub overdue: i64,
    pub closed_late: i64,
}

impl From<DsrQueueCounts> for GdprRequestSummary {
    fn from(counts: DsrQueueCounts) -> Self {
        Self {
            total: counts.total,
            open: counts.open,
            due_soon: counts.due_soon,
            overdue: counts.overdue,
            closed_late: counts.closed_late,
        }
    }
}

/// Personal data breaches, from the incident register's own counts. Exercises never count.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprBreachSummary {
    /// Incidents recorded, personal data breaches or not, exercises left out.
    pub total_incidents: i64,
    pub open_breaches: i64,
    /// Breaches whose authority or data subject notification decision is not recorded.
    pub decision_pending: i64,
    /// Breaches past the 72-hour authority notification mark without a notification.
    pub past_deadline: i64,
    pub due_soon: i64,
}

impl From<IncidentRegisterSummary> for GdprBreachSummary {
    fn from(summary: IncidentRegisterSummary) -> Self {
        Self {
            total_incidents: summary.total_incidents,
            open_breaches: summary.open_breaches,
            decision_pending: summary.breach_decision_pending,
            past_deadline: summary.breaches_past_deadline,
            due_soon: summary.breaches_due_soon,
        }
    }
}

/// Vendors that receive personal data, and transfers recorded on processing activities.
#[derive(Default, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprProcessorSummary {
    /// Vendors not ended that receive personal data or special category data.
    pub personal_data_vendors: i64,
    /// Vendors not ended for which nobody has recorded what data they receive. They are in no other count here.
    pub data_not_recorded: i64,
    /// Of those, vendors with no data processing agreement reference or link and no recorded
    /// reason there is none.
    pub without_agreement: i64,
    /// Of those, vendors whose next review date has passed.
    pub review_overdue: i64,
    /// Vendors marked as subprocessors and in use.
    pub subprocessors_in_use: i64,
    /// Active processing activities that record a transfer outside the EEA or UK.
    pub activities_with_transfers: i64,
    /// Of those, activities with no transfer safeguard recorded.
    pub transfers_without_safeguard: i64,
}

/// GDPR review engagements, where a reviewer or data protection officer inspects selected records.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprReviewSummary {
    /// Reviews in every state but completed and access ended.
    pub open: i64,
    pub closed: i64,
    /// The open review created last, or `null` when none is open.
    #[schema(required = true)]
    pub latest_open: Option<GdprReviewRef>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprReviewRef {
    pub id: String,
    pub title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprReadinessResponse {
    pub access: Member,
    /// The pack this overview is for, as `framework` and `edition` of a shipped pack.
    pub framework: String,
    pub edition: String,
    pub pack_activated: bool,
    /// The workspace's GDPR role, or `null` while nothing is recorded.
    #[schema(required = true)]
    pub profile: Option<GdprProfile>,
    /// False only for a processor-only workspace: the overview then hides the obligations only a
    /// controller has (the lawful basis of processing and answering data subject requests).
    pub controller_obligations_apply: bool,
    /// Absent while the pack is not active.
    #[schema(required = true)]
    pub readiness: Option<GdprPackReadiness>,
    pub processing: ProcessingRegisterSummary,
    /// Records of processing (Article 30) count as kept only when at least one activity is active
    /// and every active activity was reviewed within its interval.
    pub records_of_processing_kept: bool,
    pub requests: GdprRequestSummary,
    /// The workspace's retention period for closed requests, in days, or `null` when not set.
    #[schema(required = true)]
    pub request_retention_days: Option<u16>,
    pub breaches: GdprBreachSummary,
    pub processors: GdprProcessorSummary,
    pub reviews: GdprReviewSummary,
}

#[utoipa::path(
    get,
    path = "/api/gdpr/readiness",
    operation_id = "readGdprReadiness",
    params(
        ("framework" = Option<String>, Query, description = "The GDPR pack the overview is for: `eu-gdpr` (default) or `uk-gdpr`")
    ),
    responses(
        (status = 200, description = "GDPR overview: the pack's readiness figure beside the records of processing, data subject requests, personal data breaches, processors and transfers", body = GdprReadinessResponse),
        (status = 400, description = "Unknown framework", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "The GDPR overview could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<GdprReadinessQuery>, QueryRejection>,
) -> Result<Json<GdprReadinessResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let requested = query.framework.as_deref().unwrap_or(GDPR_PACKS[0].0);
    let (framework, edition) = GDPR_PACKS
        .iter()
        .copied()
        .find(|(framework, _)| *framework == requested)
        .ok_or_else(invalid)?;
    let due_soon = window.map(|Extension(window)| window);

    let computed = pack_readiness::compute_for_pack(
        &mut tx,
        &member,
        Origin::Shipped,
        framework,
        edition,
        due_soon,
        None,
    )
    .await?;
    let readiness = computed.map(|computed| GdprPackReadiness {
        as_of: computed.report.as_of(),
        judged_on: computed.report.judged_on(),
        figure: computed.report.figure().clone(),
        evidence_not_defined_count: computed.evidence_not_defined_count,
    });

    let processing = processing::store::register_summary(
        &mut tx,
        &member.workspace_id,
        due_soon.map(|window| i32::from(window.days())),
    )
    .await?;
    let records_of_processing_kept = processing.all_active_reviewed_within_interval;

    let request_settings =
        dsr::store::read_settings(&mut tx, &member.workspace_id, due_soon).await?;
    let request_reader = dsr::store::reader_for(&member)?;
    let requests =
        dsr::store::queue_counts(&mut tx, &member, request_reader, &request_settings).await?;

    let now = incidents::store::db_now(&mut tx).await?;
    let incident_settings = incidents::store::load_settings(&mut tx, &member.workspace_id).await?;
    let breaches = incidents::store::compute_summary(
        &mut tx,
        &member,
        incidents::store::Reader::Operator,
        now,
        incident_settings.breach_due_soon_hours,
    )
    .await?;

    let processors = read_processor_summary(&mut tx, &member.workspace_id).await?;
    let profile = gdpr_profile::read(&mut tx, &member.workspace_id).await?;
    let review_counts = audit_engagement::gdpr_review_counts(&mut tx, &member.workspace_id)
        .await
        .map_err(database_unavailable)?;
    let reviews = GdprReviewSummary {
        open: review_counts.open,
        closed: review_counts.closed,
        latest_open: review_counts
            .latest_open
            .map(|(id, title)| GdprReviewRef { id, title }),
    };
    let controller_obligations_apply = profile
        .as_ref()
        .is_none_or(|profile| profile.role.is_controller());

    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(GdprReadinessResponse {
        access: member,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
        pack_activated: readiness.is_some(),
        profile,
        controller_obligations_apply,
        readiness,
        processing,
        records_of_processing_kept,
        requests: requests.into(),
        request_retention_days: request_settings.retention_days,
        breaches: breaches.into(),
        processors,
        reviews,
    }))
}

async fn read_processor_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<GdprProcessorSummary, AppError> {
    sqlx::query_as::<_, GdprProcessorSummary>(sqlx::AssertSqlSafe(format!(
        "WITH personal AS (
             SELECT v.dpa_reference, v.dpa_url, v.dpa_exemption_reason, v.next_review_on
             FROM vendor_current v
             WHERE v.workspace_id = $1
               AND v.status <> 'ended'
               AND v.data_shared IN ('personal', 'special_category')
         ),
         transfers AS (
             SELECT r.transfer_safeguard
             FROM processing_activity_current r
             WHERE r.workspace_id = $1
               AND r.status = 'active'
               AND r.third_country_transfers IS NOT NULL
         )
         SELECT
             (SELECT count(*) FROM personal) AS personal_data_vendors,
             (SELECT count(*) FROM vendor_current v
              WHERE v.workspace_id = $1 AND v.status <> 'ended' AND v.data_shared IS NULL)
                 AS data_not_recorded,
             (SELECT count(*) FROM personal
              WHERE dpa_reference IS NULL AND dpa_url IS NULL AND dpa_exemption_reason IS NULL)
                 AS without_agreement,
             (SELECT count(*) FROM personal WHERE next_review_on < {TODAY_UTC}) AS review_overdue,
             (SELECT count(*) FROM vendor_current v
              WHERE v.workspace_id = $1 AND v.status = 'in_use'
                AND v.processing_role = 'subprocessor') AS subprocessors_in_use,
             (SELECT count(*) FROM transfers) AS activities_with_transfers,
             (SELECT count(*) FROM transfers WHERE transfer_safeguard IS NULL)
                 AS transfers_without_safeguard"
    )))
    .bind(workspace_id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)
}
