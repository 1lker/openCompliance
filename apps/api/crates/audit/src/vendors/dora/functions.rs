//! The functions of the financial entity (template B_06.01). A contract names those its ICT
//! services support, and from them follows whether it supports a critical or important one.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::super::{VendorRevisionBinding, request_digest, sections::Section, today, valid_date};
use super::{
    facts::{VendorIctContract, optional_line},
    group,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid},
    limits::TITLE_MAX,
    validation::{optional_text, single_line_text},
};

/// Functions a register can hold.
pub(super) const FUNCTIONS_MAX: usize = 200;
/// Characters the instructions allow for the reasons of a criticality (column 0060).
const REASONS_MAX: usize = 300;
/// The longest recovery objective: ten years in hours.
const RECOVERY_HOURS_MAX: i32 = 87_600;

/// Whether a function is critical or important (template B_06.01, column 0050).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FunctionCriticality {
    Yes,
    No,
    NotAssessed,
}

/// The impact of discontinuing a function or a service (B_06.01.0100 and B_07.01.0100).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiscontinuationImpact {
    Low,
    Medium,
    High,
    NotAssessed,
}

/// One function of the financial entity.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoraFunction {
    /// The number after "F" in its identifier. Null for a new function: the server gives it one
    /// that no function of the register ever had.
    pub(super) number: Option<i32>,
    pub(super) name: String,
    /// True for a support function, which belongs to no licensed activity.
    pub(super) is_support: bool,
    /// The licensed activity, as Annex II names it for this kind of entity.
    pub(super) activity: Option<String>,
    pub(super) criticality: Option<FunctionCriticality>,
    pub(super) reasons: Option<String>,
    /// When its criticality was last assessed.
    pub(super) assessed_on: Option<NaiveDate>,
    /// Recovery time objective in hours: 1 for less than an hour, 0 where none is defined.
    pub(super) recovery_time_hours: Option<i32>,
    /// Recovery point objective in hours, counted as the recovery time is.
    pub(super) recovery_point_hours: Option<i32>,
    pub(super) impact: Option<DiscontinuationImpact>,
    /// The company of the group that performs it, zero for the entity that keeps the register.
    /// Null while nobody said; a register without other companies does not ask.
    pub(super) company: Option<i32>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceDoraFunctions {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    /// The complete replacement list.
    #[schema(max_items = 200)]
    items: Vec<DoraFunction>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DoraFunctionsResponse {
    access: Member,
    /// Pass it as expectedRevision on the next PUT.
    revision: i32,
    items: Vec<DoraFunction>,
}

/// The list as last saved.
#[derive(Default)]
pub(super) struct Functions {
    pub(super) revision: i32,
    last_number: i32,
    pub(super) items: Vec<DoraFunction>,
}

pub(super) async fn latest(
    db: &mut PgConnection,
    workspace_id: &str,
) -> Result<Functions, AppError> {
    Ok(sqlx::query_as::<_, (i32, i32, DbJson<Vec<DoraFunction>>)>(
        "SELECT revision, last_number, items FROM dora_register_function_revisions
         WHERE workspace_id=$1 ORDER BY revision DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .map_or_else(
        Functions::default,
        |(revision, last_number, DbJson(items))| Functions {
            revision,
            last_number,
            items,
        },
    ))
}

/// Refuses a contract that names a function the register does not hold. The functions stay as they
/// are until the transaction ends, so none is removed while a contract starts to name it.
pub(super) async fn require(
    db: &mut PgConnection,
    workspace_id: &str,
    numbers: &BTreeSet<i32>,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('dora_register_functions:' || $1, 0))",
    )
    .bind(workspace_id)
    .execute(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let known: BTreeSet<_> = latest(db, workspace_id)
        .await?
        .items
        .iter()
        .filter_map(|function| function.number)
        .collect();
    if numbers.is_subset(&known) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// The functions the workspace's contracts name.
async fn in_use(db: &mut PgConnection, workspace_id: &str) -> Result<BTreeSet<i32>, AppError> {
    let contracts = sqlx::query_scalar::<_, DbJson<Vec<VendorIctContract>>>(
        "SELECT DISTINCT ON (vendor_id) items FROM vendor_section_revisions
         WHERE workspace_id=$1 AND section=$2 ORDER BY vendor_id, revision DESC",
    )
    .bind(workspace_id)
    .bind(VendorIctContract::NAME)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(contracts
        .into_iter()
        .flat_map(|DbJson(items)| items)
        .flat_map(|contract| contract.functions)
        .collect())
}

impl DoraFunction {
    fn check(&mut self, today: NaiveDate) -> Result<(), AppError> {
        self.name = single_line_text(&self.name, TITLE_MAX).ok_or_else(invalid)?;
        optional_line(&mut self.activity)?;
        self.reasons = optional_text(self.reasons.as_deref(), REASONS_MAX)?;
        let hours = |hours: Option<i32>| {
            hours.is_none_or(|hours| (0..=RECOVERY_HOURS_MAX).contains(&hours))
        };
        let is_assessed = matches!(
            self.criticality,
            Some(FunctionCriticality::Yes | FunctionCriticality::No)
        );
        let is_valid = !(self.is_support && self.activity.is_some())
            && (is_assessed || (self.assessed_on.is_none() && self.reasons.is_none()))
            && valid_date(self.assessed_on)
            && self.assessed_on.is_none_or(|date| date <= today)
            && hours(self.recovery_time_hours)
            && hours(self.recovery_point_hours);
        if is_valid { Ok(()) } else { Err(invalid()) }
    }
}

/// Checks the new list against the `saved` one, gives new functions their numbers and returns the
/// highest number given so far.
fn settle(
    items: &mut [DoraFunction],
    saved: &Functions,
    used: &BTreeSet<i32>,
    today: NaiveDate,
) -> Result<i32, AppError> {
    let known: BTreeSet<_> = saved.items.iter().filter_map(|item| item.number).collect();
    let mut last_number = saved.last_number;
    let mut numbers = BTreeSet::new();
    let mut names = BTreeSet::new();
    for item in &mut *items {
        item.check(today)?;
        let number = if let Some(number) = item.number {
            if !known.contains(&number) {
                return Err(invalid());
            }
            number
        } else {
            last_number = last_number
                .checked_add(1)
                .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
            last_number
        };
        item.number = Some(number);
        // One identifier for each company, activity and name, as the instructions say.
        if !numbers.insert(number)
            || !names.insert((
                item.company.unwrap_or_default(),
                item.is_support,
                item.activity.clone(),
                item.name.clone(),
            ))
        {
            return Err(invalid());
        }
    }
    if known
        .difference(&numbers)
        .any(|removed| used.contains(removed))
    {
        return Err(conflict(ErrorCode::DoraFunctionInUse));
    }
    Ok(last_number)
}

#[utoipa::path(
    put, path = "/api/vendors/dora-register/functions", operation_id = "replaceDoraRegisterFunctions",
    request_body = ReplaceDoraFunctions,
    responses(
        (status = 200, description = "Functions saved or replayed", body = DoraFunctionsResponse),
        (status = 400, description = "Invalid input, or two functions of a company with one activity and name", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 409, description = "Stale revision, reused request, or a contract names a removed function", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ReplaceDoraFunctions>, JsonRejection>,
) -> Result<Json<DoraFunctionsResponse>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = &input.revision.binding;
    binding.bind(&access)?;
    if input.items.len() > FUNCTIONS_MAX {
        return Err(invalid());
    }
    let digest = request_digest("dora_functions", &input)?;
    // One writer at a time for a workspace, and no contract that starts to name a function.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('dora_register_functions:' || $1, 0))",
    )
    .bind(&access.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let replayed = sqlx::query_as::<_, (i32, DbJson<Vec<DoraFunction>>, Vec<u8>)>(
        "SELECT revision, items, request_digest FROM dora_register_function_revisions
         WHERE workspace_id=$1 AND revised_by_member_id=$2 AND request_id=$3",
    )
    .bind(&access.workspace_id)
    .bind(&access.member_id)
    .bind(&binding.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (revision, items) = if let Some((revision, DbJson(items), prior)) = replayed {
        if prior != digest {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (revision, items)
    } else {
        let mut items = input.items;
        let saved = latest(&mut tx, &access.workspace_id).await?;
        if saved.revision != input.revision.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let companies = items.iter().filter_map(|item| item.company).collect();
        group::require(&mut tx, &access.workspace_id, &companies, &BTreeSet::new()).await?;
        let used = in_use(&mut tx, &access.workspace_id).await?;
        let last_number = settle(&mut items, &saved, &used, today(&mut tx).await?)?;
        let revision = saved
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        sqlx::query(
            "INSERT INTO dora_register_function_revisions
             (workspace_id,revision,items,last_number,revised_by_member_id,request_id,request_digest)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&access.workspace_id)
        .bind(revision)
        .bind(DbJson(&items))
        .bind(last_number)
        .bind(&access.member_id)
        .bind(&binding.request_id)
        .bind(digest.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        (revision, items)
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(DoraFunctionsResponse {
        access,
        revision,
        items,
    }))
}
