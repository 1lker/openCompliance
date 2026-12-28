//! The other companies of the financial entity's group and the branches of all of them (templates
//! B_01.02 and B_01.03). A workspace without any is a single company, and its register asks for
//! nothing about a group.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::super::{VendorRevisionBinding, request_digest, sections::Section, today};
use super::{
    entity::{self, DoraEntity, FinancialEntityKind},
    facts::{VendorIctContract, optional_line, valid_country, valid_lei, valid_money},
    functions,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, invalid},
    limits::TITLE_MAX,
    validation::single_line_text,
};

/// Companies and branches a register can hold beside the entity that keeps it.
pub(super) const UNITS_MAX: usize = 200;
/// The number that stands for the entity that keeps the register, which is not in the list.
pub(super) const MAINTAINER: i32 = 0;

/// The kinds of company that template B_01.02 adds to those of a financial entity (column 0040).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NonFinancialKind {
    IntraGroupProvider,
    NonFinancialOther,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(untagged)]
pub enum GroupCompanyKind {
    Financial(FinancialEntityKind),
    NonFinancial(NonFinancialKind),
}

/// Where a company stands in the group.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupPlace {
    /// Whether it is the ultimate parent in the group.
    pub(super) is_ultimate_parent: bool,
    /// The number of its direct parent, zero for the entity that keeps the register. Null while
    /// nobody said, and for the ultimate parent.
    pub(super) parent: Option<i32>,
}

/// A company of the group, or a branch in another country.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DoraGroupUnit {
    /// What contracts and functions name it by. Null for a new one: the server gives it a number
    /// that none of the register ever had.
    pub(super) number: Option<i32>,
    pub(super) name: String,
    pub(super) is_branch: bool,
    /// The LEI of a company, or the code that identifies a branch and no other.
    pub(super) code: Option<String>,
    /// ISO 3166-1 alpha-2 code.
    pub(super) country: Option<String>,
    /// Only for a company.
    pub(super) kind: Option<GroupCompanyKind>,
    /// Of a branch the parent is its head office.
    pub(super) place: GroupPlace,
    /// ISO 4217 code of its financial statements.
    pub(super) currency: Option<String>,
    /// Total assets of the past year, in whole units of the currency.
    pub(super) total_assets: Option<i64>,
    /// When the register first had it. The server sets both dates.
    #[schema(read_only)]
    pub(super) added_on: Option<NaiveDate>,
    #[schema(read_only)]
    pub(super) updated_on: Option<NaiveDate>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceDoraGroup {
    #[serde(flatten)]
    revision: VendorRevisionBinding,
    /// The complete replacement list.
    #[schema(max_items = 200)]
    items: Vec<DoraGroupUnit>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DoraGroupResponse {
    access: Member,
    /// Pass it as expectedRevision on the next PUT.
    revision: i32,
    items: Vec<DoraGroupUnit>,
}

/// The list as last saved.
#[derive(Default)]
pub(super) struct Group {
    pub(super) revision: i32,
    last_number: i32,
    pub(super) items: Vec<DoraGroupUnit>,
}

impl Group {
    pub(super) fn unit(&self, number: i32) -> Option<&DoraGroupUnit> {
        self.items.iter().find(|unit| unit.number == Some(number))
    }

    pub(super) fn companies(&self) -> impl Iterator<Item = &DoraGroupUnit> {
        self.items.iter().filter(|unit| !unit.is_branch)
    }

    pub(super) fn has_companies(&self) -> bool {
        self.companies().next().is_some()
    }

    fn is_company(&self, number: i32) -> bool {
        number == MAINTAINER || self.unit(number).is_some_and(|unit| !unit.is_branch)
    }
}

pub(super) async fn latest(db: &mut PgConnection, workspace_id: &str) -> Result<Group, AppError> {
    Ok(sqlx::query_as::<_, (i32, i32, DbJson<Vec<DoraGroupUnit>>)>(
        "SELECT revision, last_number, items FROM dora_register_group_revisions
         WHERE workspace_id=$1 ORDER BY revision DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?
    .map_or_else(Group::default, |(revision, last_number, DbJson(items))| {
        Group {
            revision,
            last_number,
            items,
        }
    }))
}

/// Refuses a record that names a company or branch the register does not hold. The list stays as it
/// is until the transaction ends, so none is removed while a record starts to name it.
pub(super) async fn require(
    db: &mut PgConnection,
    workspace_id: &str,
    companies: &BTreeSet<i32>,
    units: &BTreeSet<i32>,
) -> Result<(), AppError> {
    if companies.union(units).all(|number| *number == MAINTAINER) {
        return Ok(());
    }
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('dora_register_group:' || $1, 0))",
    )
    .bind(workspace_id)
    .execute(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let group = latest(db, workspace_id).await?;
    if companies.iter().all(|number| group.is_company(*number))
        && units
            .iter()
            .all(|number| *number == MAINTAINER || group.unit(*number).is_some())
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// One writer of the group at a time in a workspace, the entity's place in it included.
pub(super) async fn lock(db: &mut PgConnection, workspace_id: &str) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('dora_register_group:' || $1, 0))")
        .bind(workspace_id)
        .execute(db)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Whether the entity and the units fit together: every parent is a company of the group, none is
/// above itself, and no two have one code.
pub(super) fn fits(entity: &DoraEntity, units: &[DoraGroupUnit]) -> bool {
    let mut parents: BTreeMap<_, _> = units
        .iter()
        .filter(|unit| !unit.is_branch)
        .map(|unit| (unit.number.unwrap_or_default(), unit.place.parent))
        .collect();
    parents.insert(MAINTAINER, entity.place.parent);
    let has_known_parents = units
        .iter()
        .map(|unit| unit.place)
        .chain([entity.place])
        .all(|place| {
            place
                .parent
                .is_none_or(|parent| !place.is_ultimate_parent && parents.contains_key(&parent))
        });
    let reaches_top = |start: i32| {
        let mut at = Some(start);
        // A chain longer than the list comes back to itself.
        for _ in 0..=parents.len() {
            let Some(number) = at else { return true };
            at = parents.get(&number).copied().flatten();
        }
        false
    };
    let codes: Vec<_> = units
        .iter()
        .filter_map(|unit| unit.code.as_deref())
        .chain(entity.lei.as_deref())
        // A branch keeps its code as written, which can be an LEI in small letters.
        .map(str::to_uppercase)
        .collect();
    has_known_parents
        && parents.keys().copied().all(reaches_top)
        && codes.iter().collect::<BTreeSet<_>>().len() == codes.len()
}

/// The numbers that contracts and functions name.
async fn in_use(db: &mut PgConnection, workspace_id: &str) -> Result<BTreeSet<i32>, AppError> {
    let contracts = sqlx::query_scalar::<_, DbJson<Vec<VendorIctContract>>>(
        "SELECT DISTINCT ON (vendor_id) items FROM vendor_section_revisions
         WHERE workspace_id=$1 AND section=$2 ORDER BY vendor_id, revision DESC",
    )
    .bind(workspace_id)
    .bind(VendorIctContract::NAME)
    .fetch_all(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let functions = functions::latest(db, workspace_id).await?;
    Ok(contracts
        .into_iter()
        .flat_map(|DbJson(items)| items)
        .flat_map(|contract| contract.users.into_iter().chain(contract.signed_by))
        .chain(functions.items.into_iter().filter_map(|item| item.company))
        .collect())
}

impl DoraGroupUnit {
    fn check(&mut self) -> Result<(), AppError> {
        self.name = single_line_text(&self.name, TITLE_MAX).ok_or_else(invalid)?;
        optional_line(&mut self.code)?;
        if !self.is_branch
            && let Some(code) = &mut self.code
        {
            code.make_ascii_uppercase();
        }
        let is_branch_only = self.kind.is_none()
            && !self.place.is_ultimate_parent
            && self.currency.is_none()
            && self.total_assets.is_none();
        let is_valid = if self.is_branch {
            is_branch_only
        } else {
            self.code.as_deref().is_none_or(valid_lei)
                && valid_money(self.currency.as_deref(), self.total_assets)
        };
        if is_valid && self.country.as_deref().is_none_or(valid_country) {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

/// Checks the new list against the `saved` one, gives new units their numbers and dates, and
/// returns the highest number given so far.
fn settle(
    items: &mut [DoraGroupUnit],
    saved: &Group,
    used: &BTreeSet<i32>,
    today: NaiveDate,
) -> Result<i32, AppError> {
    let mut last_number = saved.last_number;
    let mut numbers = BTreeSet::new();
    for item in &mut *items {
        item.check()?;
        let before = item
            .number
            .map(|number| saved.unit(number).ok_or_else(invalid));
        if let Some(before) = before.transpose()? {
            if before.is_branch != item.is_branch {
                return Err(invalid());
            }
            item.added_on = before.added_on;
            item.updated_on = before.updated_on;
            if item != before {
                item.updated_on = Some(today);
            }
        } else {
            last_number = last_number
                .checked_add(1)
                .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
            item.number = Some(last_number);
            item.added_on = Some(today);
            item.updated_on = Some(today);
        }
        if !numbers.insert(item.number) {
            return Err(invalid());
        }
    }
    let is_named = |number: i32| {
        used.contains(&number) || items.iter().any(|item| item.place.parent == Some(number))
    };
    if saved
        .items
        .iter()
        .filter(|unit| !numbers.contains(&unit.number))
        .any(|removed| removed.number.is_some_and(is_named))
    {
        return Err(conflict(ErrorCode::DoraUnitInUse));
    }
    Ok(last_number)
}

#[utoipa::path(
    put, path = "/api/vendors/dora-register/group", operation_id = "replaceDoraRegisterGroup",
    request_body = ReplaceDoraGroup,
    responses(
        (status = 200, description = "Companies and branches saved or replayed", body = DoraGroupResponse),
        (status = 400, description = "Invalid input, a wrong LEI, a code used twice, or a company above itself", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 409, description = "Stale revision, reused request, or another record names a removed company or branch", body = ApiError),
        (status = 500, description = "Database unavailable", body = ApiError)
    )
)]
pub async fn replace(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ReplaceDoraGroup>, JsonRejection>,
) -> Result<Json<DoraGroupResponse>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let binding = &input.revision.binding;
    binding.bind(&access)?;
    if input.items.len() > UNITS_MAX {
        return Err(invalid());
    }
    let digest = request_digest("dora_group", &input)?;
    lock(&mut tx, &access.workspace_id).await?;
    let replayed = sqlx::query_as::<_, (i32, DbJson<Vec<DoraGroupUnit>>, Vec<u8>)>(
        "SELECT revision, items, request_digest FROM dora_register_group_revisions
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
        let (_, entity) = entity::latest(&mut tx, &access.workspace_id).await?;
        let mut used = in_use(&mut tx, &access.workspace_id).await?;
        used.extend(entity.place.parent);
        let last_number = settle(&mut items, &saved, &used, today(&mut tx).await?)?;
        if !fits(&entity, &items) {
            return Err(invalid());
        }
        let revision = saved
            .revision
            .checked_add(1)
            .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))?;
        sqlx::query(
            "INSERT INTO dora_register_group_revisions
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
    Ok(Json(DoraGroupResponse {
        access,
        revision,
        items,
    }))
}
