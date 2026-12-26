//! The financial entity that keeps the register (template B_01.01).

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::super::{VendorRevisionBinding, request_digest};
use super::{
    facts::{optional_line, valid_country, valid_lei, valid_money},
    group::{self, GroupPlace},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid},
};

/// The kinds of financial entity of template B_01.01, column 0040.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FinancialEntityKind {
    CreditInstitution,
    PaymentInstitution,
    AccountInformationServiceProvider,
    ElectronicMoneyInstitution,
    InvestmentFirm,
    CryptoAssetServiceProvider,
    AssetReferencedTokenIssuer,
    CentralSecuritiesDepository,
    CentralCounterparty,
    TradingVenue,
    TradeRepository,
    AlternativeInvestmentFundManager,
    ManagementCompany,
    DataReportingServiceProvider,
    InsuranceUndertaking,
    InsuranceIntermediary,
    OccupationalRetirementInstitution,
    CreditRatingAgency,
    CriticalBenchmarkAdministrator,
    CrowdfundingServiceProvider,
    SecuritisationRepository,
    Other,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoraEntity {
    pub(super) name: Option<String>,
    /// Legal entity identifier (ISO 17442).
    pub(super) lei: Option<String>,
    /// ISO 3166-1 alpha-2 code of the country that licensed or registered it.
    pub(super) country: Option<String>,
    pub(super) kind: Option<FinancialEntityKind>,
    /// The authority the register is reported to. Only a report needs it.
    pub(super) authority: Option<String>,
    /// Asked only where the register has other companies of a group, as are the two below.
    #[serde(default)]
    #[schema(required = true)]
    pub(super) place: GroupPlace,
    /// ISO 4217 code of its financial statements.
    pub(super) currency: Option<String>,
    /// Total assets of the past year, in whole units of the currency.
    pub(super) total_assets: Option<i64>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceDoraEntity {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    entity: DoraEntity,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DoraEntityResponse {
    access: Member,
    /// Pass it as expectedRevision on the next PUT; zero while nothing is recorded.
    revision: i32,
    entity: DoraEntity,
}

pub(super) async fn latest(
    db: &mut PgConnection,
    workspace_id: &str,
) -> Result<(i32, DoraEntity), AppError> {
    Ok(sqlx::query_as::<_, (i32, DbJson<DoraEntity>)>(
        "SELECT revision, entity FROM dora_register_entity_revisions
         WHERE workspace_id=$1 ORDER BY revision DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .map_or_else(Default::default, |(revision, DbJson(entity))| {
        (revision, entity)
    }))
}

/// When the entity was first recorded and when it was last changed.
pub(super) async fn dates(
    db: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<(NaiveDate, NaiveDate)>, AppError> {
    let (first, last) = sqlx::query_as::<_, (Option<NaiveDate>, Option<NaiveDate>)>(
        "SELECT (min(revised_at) AT TIME ZONE 'UTC')::date,
                (max(revised_at) AT TIME ZONE 'UTC')::date
         FROM dora_register_entity_revisions WHERE workspace_id=$1",
    )
    .bind(workspace_id)
    .fetch_one(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(first.zip(last))
}

#[utoipa::path(
    put, path = "/api/vendors/dora-register/entity", operation_id = "replaceDoraRegisterEntity",
    request_body = ReplaceDoraEntity,
    responses(
        (status = 200, description = "Entity saved or replayed", body = DoraEntityResponse),
        (status = 400, description = "Invalid input or a wrong LEI", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 409, description = "Stale revision or reused request", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ReplaceDoraEntity>, JsonRejection>,
) -> Result<Json<DoraEntityResponse>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = &input.revision.binding;
    binding.bind(&access)?;
    let digest = request_digest("dora_entity", &input)?;
    // One writer at a time for a workspace, also before its first revision.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('dora_register_entity:' || $1, 0))")
        .bind(&access.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let saved = sqlx::query_as::<_, (i32, DbJson<DoraEntity>, Vec<u8>)>(
        "SELECT revision, entity, request_digest FROM dora_register_entity_revisions
         WHERE workspace_id=$1 AND revised_by_member_id=$2 AND request_id=$3",
    )
    .bind(&access.workspace_id)
    .bind(&access.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (revision, entity) = if let Some((revision, DbJson(entity), prior)) = saved {
        if prior != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (revision, entity)
    } else {
        let mut entity = input.entity;
        for line in [&mut entity.name, &mut entity.lei, &mut entity.authority] {
            optional_line(line)?;
        }
        if let Some(lei) = &mut entity.lei {
            lei.make_ascii_uppercase();
        }
        if entity.lei.as_deref().is_some_and(|lei| !valid_lei(lei))
            || entity
                .country
                .as_deref()
                .is_some_and(|code| !valid_country(code))
            || !valid_money(entity.currency.as_deref(), entity.total_assets)
        {
            return Err(invalid());
        }
        group::lock(&mut tx, &access.workspace_id).await?;
        let units = group::latest(&mut tx, &access.workspace_id).await?;
        if !group::fits(&entity, &units.items) {
            return Err(invalid());
        }
        let (current, _) = latest(&mut tx, &access.workspace_id).await?;
        if current != input.revision.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let revision = current
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        sqlx::query(
            "INSERT INTO dora_register_entity_revisions
             (workspace_id,revision,entity,revised_by_member_id,request_id,request_digest)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(&access.workspace_id)
        .bind(revision)
        .bind(DbJson(&entity))
        .bind(&access.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        (revision, entity)
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DoraEntityResponse {
        access,
        revision,
        entity,
    }))
}
