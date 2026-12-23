use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member, Role},
    capabilities::{Capability, Reach},
    errors,
    people::profile_display_name_sql,
    route_guard::{Admits, INCIDENT_OWNERS, VENDOR_OWNERS, VULNERABILITY_OWNERS},
    valid_id,
};

pub use open_compliance_core::limits::PAGE_SIZE;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberQuery {
    workspace_id: String,
    member_id: String,
    role: Role,
    prefix: Option<String>,
    after: Option<String>,
    capability: Option<Capability>,
    reach: Option<Reach>,
    owner_of: Option<OwnedRecord>,
}

/// A record whose owner has to be able to open it.
#[derive(Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OwnedRecord {
    Vendor,
    Vulnerability,
    Incident,
}

impl OwnedRecord {
    /// The rule the record's own owner change applies.
    const fn owners(self) -> Admits {
        match self {
            Self::Vendor => VENDOR_OWNERS,
            Self::Vulnerability => VULNERABILITY_OWNERS,
            Self::Incident => INCIDENT_OWNERS,
        }
    }
}

/// A member offered in the picker, by display name (empty when the member has not set one), with the
/// contact email that tells two members of the same name apart.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AssignmentMember {
    member_id: String,
    display_name: String,
    role: Role,
    #[schema(required = true)]
    contact_email: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberPage {
    access: Member,
    member_ids: Vec<String>,
    /// The same members in the same order, with their display names and contact emails.
    members: Vec<AssignmentMember>,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/workspace/members", operation_id = "listAssignmentMembers",
    params(
        ("workspaceId" = String, Query, description = "Active operator workspace"),
        ("memberId" = String, Query, description = "Active operator member ID"),
        ("role" = Role, Query, description = "Role to include in the assignment picker"),
        ("prefix" = Option<String>, Query, description = "Literal prefix of the member ID or, ignoring case, of the display name; up to 64 characters"),
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page using the same role, prefix, capability and ownerOf filter"),
        ("capability" = Option<Capability>, Query, description = "Restrict operator results to members whose presets or custom role grant this capability (requires role=operator)"),
        ("reach" = Option<Reach>, Query, description = "Minimum reach required for capability; defaults to workspace (requires capability)"),
        ("ownerOf" = Option<OwnedRecord>, Query, description = "Restrict operator results to members who may own this kind of record, on top of any capability filter (requires role=operator)")
    ),
    responses(
        (status = 200, description = "Up to 30 members of the active operator workspace with their display names, role and contact email, in ascending member ID order", body = MemberPage),
        (status = 400, description = "Invalid role, capability, reach, ownerOf, prefix or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator session binding changed", body = ApiError),
        (status = 404, description = "Member lookup unavailable in this scope", body = ApiError),
        (status = 500, description = "Members could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<MemberQuery>, QueryRejection>,
) -> Result<Json<MemberPage>, AppError> {
    let (mut tx, access) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    if query.workspace_id != access.workspace_id {
        return Err(errors::not_found());
    }
    if query.member_id != access.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    let prefix = query.prefix.as_deref().unwrap_or_default();
    let requested_role = query.role;
    if prefix.chars().count() > 64
        || prefix.chars().any(char::is_control)
        || query.after.as_deref().is_some_and(|id| !valid_id(id))
        || (query.reach.is_some() && query.capability.is_none())
        || ((query.capability.is_some() || query.owner_of.is_some())
            && requested_role != Role::Operator)
    {
        return Err(errors::invalid());
    }
    let capability_clause = match query.capability {
        Some(capability) => {
            let reach = query.reach.unwrap_or(Reach::Workspace);
            format!(
                " AND {}",
                Admits::holding(capability, reach).member_sql("member")
            )
        }
        None => String::new(),
    };
    let owner_clause = query.owner_of.map_or_else(String::new, |record| {
        format!(" AND {}", record.owners().member_sql("member"))
    });
    let display_name_sql = profile_display_name_sql!("profile");
    let mut members = sqlx::query_as::<_, AssignmentMember>(sqlx::AssertSqlSafe(format!(
        "SELECT member.member_id, COALESCE({display_name_sql}, '') AS display_name, member.role,
                profile.contact_email
         FROM workspace_members member
         LEFT JOIN workspace_member_profiles profile
           ON (profile.workspace_id, profile.member_id) = (member.workspace_id, member.member_id)
         WHERE member.workspace_id = $1 AND member.role = $2{capability_clause}{owner_clause}
           AND ($3::text IS NULL OR member.member_id > $3)
           AND (starts_with(member.member_id, $4) OR starts_with(lower(COALESCE({display_name_sql}, '')), lower($4)))
         ORDER BY member.member_id LIMIT $5"
    )))
    .bind(&access.workspace_id)
    .bind(requested_role)
    .bind(query.after)
    .bind(prefix)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_after = if members.len() > PAGE_SIZE {
        members.truncate(PAGE_SIZE);
        members.last().map(|member| member.member_id.clone())
    } else {
        None
    };
    let member_ids = members
        .iter()
        .map(|member| member.member_id.clone())
        .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MemberPage {
        access,
        member_ids,
        members,
        next_after,
    }))
}
