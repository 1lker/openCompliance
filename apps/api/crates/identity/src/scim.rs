//! Workspace provisioning. The URL never selects a tenant independently of the token.
use crate::{AppError, AppState, access, api_tokens as admin, errors, members::types::MemberError};
use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use open_compliance_core::api_tokens::{self, ApiToken, Settings};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

mod directory;
mod routes;
pub use routes::*;

#[utoipa::path(get,path="/api/workspace/scim",operation_id="scimSettings",
    responses((status=200,description="Provisioning tokens without secrets and recent changes")))]
pub async fn settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
) -> Result<Json<Value>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let statement = admin::row_statement(
        "AND t.scopes = ARRAY['scim'] AND t.revoked_at IS NULL AND t.expires_at > statement_timestamp() ORDER BY t.id DESC",
    );
    let tokens: Vec<admin::ApiTokenRow> =
        sqlx::query_as::<_, admin::StoredRow>(sqlx::AssertSqlSafe(statement.as_str()))
            .bind(&actor.workspace_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .into_iter()
            .map(Into::into)
            .collect();
    let events: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('action',action,'at',recorded_at,'token',t.name)
         FROM scim_events e JOIN api_tokens t ON (e.workspace_id,e.token_id)=(t.workspace_id,t.id)
         WHERE e.workspace_id=$1 ORDER BY e.id DESC LIMIT 20",
    )
    .bind(&actor.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let expiry = admin::expiry_choice(&mut tx, admin::settings(extension))
        .await
        .map_err(errors::database_unavailable)?
        .choice;
    Ok(Json(
        json!({"access":actor,"tokens":tokens,"events":events,"expiry":expiry}),
    ))
}

#[derive(Deserialize)]
pub struct Params {
    workspace: String,
    id: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    filter: Option<String>,
    start_index: Option<u32>,
    count: Option<u32>,
}
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Users,
    Groups,
}
enum Action {
    List,
    Read,
    Create(Value),
    Replace(Value),
    Patch(Value),
    Delete,
}

fn response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/scim+json")],
        Json(body),
    )
        .into_response()
}

pub struct Failure(StatusCode, &'static str);
fn invalid() -> Failure {
    Failure(StatusCode::BAD_REQUEST, "invalidValue")
}
fn missing() -> Failure {
    Failure(StatusCode::NOT_FOUND, "Resource not found")
}
impl From<sqlx::Error> for Failure {
    fn from(e: sqlx::Error) -> Self {
        if e.as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            Self(StatusCode::CONFLICT, "uniqueness")
        } else {
            Self(StatusCode::INTERNAL_SERVER_ERROR, "Directory unavailable")
        }
    }
}
impl From<MemberError> for Failure {
    fn from(e: MemberError) -> Self {
        Self(AppError::from(e).status(), "Membership change refused")
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut body = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":self.0.as_str(),"detail":self.1});
        if matches!(
            self.1,
            "invalidValue" | "invalidFilter" | "invalidPath" | "uniqueness"
        ) {
            body["scimType"] = json!(self.1);
        }
        response(self.0, body)
    }
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Users => "User",
            Self::Groups => "Group",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Users => "userName",
            Self::Groups => "displayName",
        }
    }
    fn schema(self) -> String {
        format!("urn:ietf:params:scim:schemas:core:2.0:{}", self.name())
    }
}

async fn serve(
    state: AppState,
    headers: HeaderMap,
    path: Params,
    query: Result<Query<Page>, QueryRejection>,
    kind: Kind,
    action: Action,
) -> Result<Response, Failure> {
    let (mut tx, token) = api_tokens::guard(&state, &headers)
        .await
        .map_err(|e| Failure(e.status(), "Token refused"))?;
    if token.workspace_id != path.workspace {
        return Err(missing());
    }
    let id = path
        .id
        .map(|s| s.parse::<i64>().map_err(|_| missing()))
        .transpose()?;
    let page = query.map_err(|_| invalid())?.0;
    let w = &token.workspace_id;
    if matches!(action, Action::List | Action::Read) {
        return Ok(response(
            StatusCode::OK,
            read(&mut tx, w, kind, id, page).await?,
        ));
    }
    let (id, action) = directory::write(&mut tx, &token, kind, id, action).await?;
    sqlx::query("INSERT INTO scim_events(workspace_id,token_id,action) VALUES ($1,$2,$3)")
        .bind(w)
        .bind(token.id)
        .bind(format!("{} {action}", kind.name()))
        .execute(&mut *tx)
        .await?;
    let result = if action == "deleted" {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let resource = read(&mut tx, w, kind, Some(id), page).await?;
        if action == "created" {
            let mut result = response(StatusCode::CREATED, resource);
            let location = format!("/api/v1/scim/v2/{w}/{}s/{id}", kind.name());
            result
                .headers_mut()
                .insert(header::LOCATION, location.parse().map_err(|_| invalid())?);
            result
        } else {
            response(StatusCode::OK, resource)
        }
    };
    tx.commit().await?;
    Ok(result)
}

// The resource is projected from live membership, so a local revocation is visible to the IdP.
const USERS: &str = "SELECT u.id, u.user_name AS key, u.external_id, jsonb_build_object(
    'userName',u.user_name,'displayName',p.display_name,'active',m.member_id IS NOT NULL,
    'emails',jsonb_build_array(jsonb_build_object('value',p.contact_email,'primary',true))) AS data
    FROM scim_users u JOIN workspace_member_profiles p USING(workspace_id,member_id)
    LEFT JOIN workspace_members m USING(workspace_id,member_id)
    WHERE u.workspace_id=$1 AND p.tombstoned_at IS NULL";
const GROUPS: &str = "SELECT g.id,g.display_name AS key,g.external_id,jsonb_build_object(
    'displayName',g.display_name,'members',COALESCE((SELECT jsonb_agg(jsonb_build_object('value',user_id::text) ORDER BY user_id)
    FROM scim_memberships WHERE workspace_id=$1 AND group_id=g.id),'[]')) AS data
    FROM scim_groups g WHERE g.workspace_id=$1";

async fn read(
    db: &mut PgConnection,
    w: &str,
    kind: Kind,
    id: Option<i64>,
    page: Page,
) -> Result<Value, Failure> {
    let mut field = "";
    let mut value = String::new();
    if let Some(filter) = page.filter.as_deref().filter(|_| id.is_none()) {
        let bad = || Failure(StatusCode::BAD_REQUEST, "invalidFilter");
        let (key, rest) = filter.trim().split_once(' ').ok_or_else(bad)?;
        let (op, raw) = rest.trim_start().split_once(' ').ok_or_else(bad)?;
        if !op.eq_ignore_ascii_case("eq") {
            return Err(bad());
        }
        field = if key.eq_ignore_ascii_case(kind.key()) {
            "key"
        } else if key.eq_ignore_ascii_case("externalId") {
            "external"
        } else if key.eq_ignore_ascii_case("id") {
            "id"
        } else {
            return Err(bad());
        };
        value = serde_json::from_str(raw).map_err(|_| bad())?;
    }
    let start = page.start_index.unwrap_or(1).max(1);
    let count = page.count.unwrap_or(100).min(200);
    let source = match kind {
        Kind::Users => USERS,
        Kind::Groups => GROUPS,
    };
    let statement = format!("WITH found AS NOT MATERIALIZED ({source}), filtered AS NOT MATERIALIZED (
        SELECT * FROM found WHERE ($2::bigint IS NULL OR id=$2) AND
        CASE $3::text WHEN 'key' THEN lower(key)=lower($4) WHEN 'external' THEN external_id=$4 WHEN 'id' THEN id::text=$4 ELSE true END)
        SELECT (SELECT count(*) FROM filtered),
        ARRAY(SELECT data || jsonb_strip_nulls(jsonb_build_object('id',id::text,'externalId',external_id,
          'schemas',jsonb_build_array($7::text),'meta',jsonb_build_object('resourceType',$8::text)))
          FROM filtered ORDER BY id LIMIT $5 OFFSET $6)");
    let (total, mut resources): (i64, Vec<Value>) =
        sqlx::query_as(sqlx::AssertSqlSafe(statement.as_str()))
            .bind(w)
            .bind(id)
            .bind(field)
            .bind(value)
            .bind(if id.is_some() { 1 } else { i64::from(count) })
            .bind(if id.is_some() {
                0
            } else {
                i64::from(start - 1)
            })
            .bind(kind.schema())
            .bind(kind.name())
            .fetch_one(db)
            .await?;
    if id.is_some() {
        return resources.pop().ok_or_else(missing);
    }
    Ok(
        json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"startIndex":start,
        "itemsPerPage":resources.len(),"totalResults":total,"Resources":resources}),
    )
}
