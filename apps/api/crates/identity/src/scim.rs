//! Workspace provisioning. The URL never selects a tenant independently of the token.
use crate::{AppError, AppState, access, api_tokens as admin, errors, members::types::MemberError};
use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use open_compliance_core::{
    api_tokens::{self, ApiToken, Settings},
    outbound_mail::Mailer,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

mod directory;
mod reopening;
mod routes;
pub use reopening::*;
pub use routes::*;

mod settings;
use crate::{ErrorCode, capabilities::Preset};
pub use settings::*;

fn payload_error(error: JsonRejection) -> Failure {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        Failure(
            AppError::payload_too_large(ErrorCode::PayloadTooLarge),
            "Payload too large",
        )
    } else {
        invalid_value()
    }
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

// Keep protocol details until the handler boundary. AppError owns the HTTP response.
struct Failure(AppError, &'static str);

fn invalid_value() -> Failure {
    Failure(errors::invalid(), "invalidValue")
}

fn missing() -> Failure {
    Failure(errors::not_found(), "Resource not found")
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            Self(errors::conflict(ErrorCode::Conflict), "uniqueness")
        } else {
            Self(errors::database_unavailable(error), "Directory unavailable")
        }
    }
}

impl From<MemberError> for Failure {
    fn from(error: MemberError) -> Self {
        Self(error.into(), "Membership change refused")
    }
}

impl From<Failure> for AppError {
    fn from(Failure(error, detail): Failure) -> Self {
        let mut body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": error.status().as_str(),
            "detail": detail,
            "error": error.code().as_str(),
        });
        if matches!(
            detail,
            "invalidValue" | "invalidFilter" | "invalidPath" | "uniqueness"
        ) {
            body["scimType"] = json!(detail);
        }
        AppError::with_payload(error.status(), error.code(), body).with_header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/scim+json"),
        )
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
) -> Result<Response, AppError> {
    serve_and_tell(state, None, headers, path, query, kind, action).await
}

/// [`serve`] for a request that can give an administrator another address: `mailer` tells them.
async fn serve_and_tell(
    state: AppState,
    mailer: Option<Extension<Mailer>>,
    headers: HeaderMap,
    path: Params,
    query: Result<Query<Page>, QueryRejection>,
    kind: Kind,
    action: Action,
) -> Result<Response, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    if token.workspace_id != path.workspace {
        return Err(missing().into());
    }
    let id = path
        .id
        .map(|s| s.parse::<i64>().map_err(|_| missing()))
        .transpose()?;
    let page = query.map_err(|_| invalid_value())?.0;
    let w = &token.workspace_id;
    if matches!(action, Action::List | Action::Read) {
        return Ok(response(
            StatusCode::OK,
            read(&mut tx, w, kind, id, page).await?,
        ));
    }
    // Attribution travels with every membership event in this transaction only.
    sqlx::query("SELECT set_config('app.scim_token', $1, true)")
        .bind(token.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(Failure::from)?;
    let (id, action, told) = directory::write(
        &mut tx,
        &token,
        state.access.oidc.is_none(),
        kind,
        id,
        action,
    )
    .await?;
    api_tokens::event(&mut tx, &token, "scim_sync")
        .await
        .map_err(Failure::from)?;
    prune(&mut tx, w).await.map_err(Failure::from)?;
    let result = if action == "deleted" {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let resource = read(&mut tx, w, kind, Some(id), page).await?;
        if action == "created" {
            let mut result = response(StatusCode::CREATED, resource);
            let location = format!("/api/v1/scim/v2/{w}/{}s/{id}", kind.name());
            result.headers_mut().insert(
                header::LOCATION,
                location.parse().map_err(|_| invalid_value())?,
            );
            result
        } else {
            response(StatusCode::OK, resource)
        }
    };
    tx.commit().await.map_err(Failure::from)?;
    // The change is saved whether or not the mail server takes the emails, and does not wait.
    if let Some((Extension(mailer), mail)) = mailer.zip(told) {
        tokio::spawn(async move { mail.send(&mailer).await });
    }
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
        let bad = || Failure(errors::invalid(), "invalidFilter");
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
