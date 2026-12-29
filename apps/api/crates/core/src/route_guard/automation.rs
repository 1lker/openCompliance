//! Versioned, allow-listed calls to the same guarded routes used by members.
//! No URL, workspace, member or browser credentials come from the caller.
use crate::invalid_field::{InField, InvalidFieldError, invalid_field, refused_token_body};
use axum::{
    Extension, Json,
    extract::rejection::JsonRejection,
    extract::{Query, State},
    http::{Extensions, HeaderMap, Method, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use super::InternalApi;
use crate::{
    ApiError, AppError, AppState,
    api_tokens::{self, Scope},
    errors, valid_id,
};

struct Call {
    state: AppState,
    internal: InternalApi,
    extensions: Extensions,
    headers: HeaderMap,
}

impl Call {
    async fn send(
        self,
        scope: Scope,
        path: String,
        mut body: Option<Value>,
    ) -> Result<Response, AppError> {
        let (mut tx, token) = api_tokens::guard(&self.state, &self.headers).await?;
        let event = match scope {
            Scope::ReadRecords => "api_token_records_read",
            Scope::CreateEvidence => "api_token_evidence_requested",
            Scope::RunConnectorCheck => "api_token_connector_requested",
            Scope::ExportAuditHandoff => "api_token_handoff_requested",
            Scope::ReadStatus
            | Scope::PushResults
            | Scope::PushRecords
            | Scope::ReadCodeCheckSettings
            | Scope::PushCodeCheckResults
            | Scope::UploadEvidence
            | Scope::RecordChanges
            | Scope::AiAssistant
            | Scope::AiAssistantWrite
            | Scope::ManageWebhooks
            | Scope::RotateToken
            | Scope::ManageFrameworks
            | Scope::WriteControls
            | Scope::WriteRisks
            | Scope::WritePolicies
            | Scope::WriteVendors
            | Scope::EmbedSignIn
            | Scope::WriteTasks
            | Scope::Scim => return Err(errors::invalid()),
        };
        if !token.scopes.contains(&scope) {
            return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
        }
        // Record the request before dispatch. A connector may spend minutes outside
        // the database. The member route records its outcome in its own transaction.
        api_tokens::event(&mut tx, &token, event)
            .await
            .map_err(errors::database_unavailable)?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        let method = if let Some(input) = &mut body {
            input["workspaceId"] = json!(token.workspace_id);
            input["memberId"] = json!(token.actor_id);
            Method::POST
        } else {
            Method::GET
        };
        let mut auth = HeaderMap::new();
        auth.insert(
            header::AUTHORIZATION,
            self.headers[header::AUTHORIZATION].clone(),
        );
        let request = self.internal.dispatch(
            method,
            &path,
            body.as_ref(),
            &self.extensions,
            Some(self.state.access.origin()),
        );
        api_tokens::DELEGATED.scope((auth, scope), request).await
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Records {
    kind: String,
    id: Option<String>,
    page: Option<u32>,
    after: Option<String>,
    checked_at: Option<String>,
    limit: Option<u32>,
    control_id: Option<String>,
    scope: Option<String>,
    group: Option<String>,
}

/// Tasks, manual evidence, evidence requests and documents: their member routes sit in My
/// work, under a control or in the document library, so they take their own parameters.
fn scoped(query: &Records) -> Result<Option<String>, AppError> {
    let kind = query.kind.as_str();
    if !matches!(
        kind,
        "tasks" | "evidence" | "evidence-requests" | "documents"
    ) {
        if query.control_id.is_some() || query.scope.is_some() || query.group.is_some() {
            return Err(errors::invalid());
        }
        return Ok(None);
    }
    let control = query.control_id.as_deref().map(positive).transpose()?;
    let id = query.id.as_deref().map(positive).transpose()?;
    let tasks = kind == "tasks";
    let register = kind == "evidence-requests" && control.is_none();
    if query.limit.is_some()
        || query.checked_at.is_some()
        || (query.scope.is_some() || query.group.is_some()) && (!tasks || id.is_some())
        || id.is_some() && (query.page.is_some() || query.after.is_some())
        || query.page.is_some() && !register
        || query.after.is_some() && (register || tasks && query.group.is_none())
    {
        return Err(errors::invalid());
    }
    let mut params = url::form_urlencoded::Serializer::new(String::new());
    let mut cursor = "before";
    let base = match (kind, control, id) {
        ("documents", None, Some(id)) => format!("/documents/{id}"),
        ("documents", None, None) => "/documents".to_owned(),
        ("tasks", None, Some(id)) => format!("/work-items/ad-hoc/{id}"),
        ("tasks", None, None) => {
            cursor = "cursor";
            params.append_pair("kind", "ad_hoc_task");
            if let Some(scope) = &query.scope {
                if !matches!(scope.as_str(), "mine" | "everyone" | "no_owner") {
                    return Err(errors::invalid());
                }
                params.append_pair("scope", scope);
            }
            match query.group.as_deref() {
                Some(
                    group @ ("overdue" | "due_today" | "due_soon" | "upcoming" | "waiting"
                    | "no_date"),
                ) => format!("/my-work/{group}"),
                Some(_) => return Err(errors::invalid()),
                None => "/my-work".to_owned(),
            }
        }
        ("evidence", Some(control), None) => format!("/controls/{control}/manual-evidence"),
        ("evidence-requests", Some(control), Some(id)) => {
            format!("/controls/{control}/evidence-requests/{id}")
        }
        ("evidence-requests", Some(control), None) => {
            format!("/controls/{control}/evidence-requests")
        }
        ("evidence-requests", None, None) => "/workspace/evidence-requests".to_owned(),
        _ => return Err(errors::invalid()),
    };
    if let Some(page) = query.page {
        params.append_pair("page", &page.to_string());
    }
    if let Some(after) = &query.after {
        params.append_pair(cursor, after);
    }
    let suffix = params.finish();
    Ok(Some(if suffix.is_empty() {
        base
    } else {
        format!("{base}?{suffix}")
    }))
}

#[utoipa::path(
    get, path = "/api/v1/records", operation_id = "readTokenRecords",
    params(("kind" = String, Query), ("id" = Option<String>, Query),
           ("page" = Option<u32>, Query), ("after" = Option<String>, Query),
           ("checkedAt" = Option<String>, Query), ("limit" = Option<u32>, Query),
           ("controlId" = Option<String>, Query, description = "The control of kind=evidence, and of one control's kind=evidence-requests"),
           ("scope" = Option<String>, Query, description = "For kind=tasks: mine (default), everyone or no_owner"),
           ("group" = Option<String>, Query, description = "For kind=tasks: one due date group, to continue it with after")),
    responses((status = 200, description = "The requested register page or record", body = Object),
              (status = 400, description = "Invalid kind, ID or paging", body = ApiError),
              (status = 404, description = "Record not found", body = ApiError))
)]
pub async fn records(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: Extensions,
    headers: HeaderMap,
    Query(query): Query<Records>,
) -> Result<Response, AppError> {
    if let Some(path) = scoped(&query)? {
        return Call {
            state,
            internal,
            extensions,
            headers,
        }
        .send(Scope::ReadRecords, path, None)
        .await;
    }
    let base = match query.kind.as_str() {
        "controls" => "/controls",
        "risks" => "/program/risks",
        "policies" => "/program/policies",
        "vendors" => "/vendors",
        "incidents" => "/incidents",
        "audits" => "/audit-engagements",
        "access-reviews" => "/access-reviews",
        "corrective-actions" => "/nonconformities",
        "vulnerabilities" => "/vulnerabilities",
        "checks" => "/check-summaries",
        _ => return Err(errors::invalid()),
    };
    let checks = base == "/check-summaries";
    let paged = matches!(
        query.kind.as_str(),
        "controls" | "risks" | "vendors" | "incidents" | "vulnerabilities"
    );
    if query.page.is_some() && (!paged || query.after.is_some())
        || query.limit.is_some() && !checks
        || query.checked_at.is_some() != (checks && query.after.is_some())
    {
        return Err(errors::invalid());
    }
    let path = if let Some(id) = query.id {
        if query.page.is_some() || query.after.is_some() || query.limit.is_some() {
            return Err(errors::invalid());
        }
        if checks {
            if id.is_empty() || id.len() > 512 || matches!(id.as_str(), "." | "..") {
                return Err(errors::invalid());
            }
            let mut url =
                url::Url::parse("https://localhost/checks").map_err(|_| errors::invalid())?;
            url.path_segments_mut()
                .map_err(|_| errors::invalid())?
                .push(&id);
            url.path().to_owned()
        } else if base == "/audit-engagements" {
            format!("{base}/{}", engagement_id(&id)?)
        } else {
            let id = positive(&id)?;
            if base == "/controls" {
                format!("{base}/{id}/revisions")
            } else {
                format!("{base}/{id}")
            }
        }
    } else {
        let mut params = url::form_urlencoded::Serializer::new(String::new());
        if let Some(page) = query.page {
            params.append_pair("page", &page.to_string());
        }
        if let Some(after) = query.after {
            let key = match base {
                "/audit-engagements" => "after",
                "/check-summaries" => "afterId",
                _ => "before",
            };
            params.append_pair(key, &after);
        }
        if let Some(date) = query.checked_at {
            params.append_pair("afterCheckedAt", &date);
        }
        if let Some(limit) = query.limit {
            params.append_pair("limit", &limit.to_string());
        }
        let suffix = params.finish();
        if suffix.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{suffix}")
        }
    };
    Call {
        state,
        internal,
        extensions,
        headers,
    }
    .send(Scope::ReadRecords, path, None)
    .await
}

// Engagements use UUIDs. Exclude static sibling routes such as /reviewers.
fn engagement_id(value: &str) -> Result<&str, AppError> {
    let valid = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    valid.then_some(value).ok_or_else(errors::invalid)
}

fn positive(value: &str) -> Result<i64, AppError> {
    value
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(errors::invalid)
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenEvidence {
    control_id: String,
    request_id: String,
    expected_revision: i32,
    title: String,
    document_reference: String,
    document_digest: Option<String>,
    evidence_on: String,
    covers_from: Option<String>,
    covers_to: Option<String>,
    valid_until: Option<String>,
}

#[utoipa::path(
    post, path = "/api/v1/evidence", operation_id = "createTokenEvidence",
    request_body = TokenEvidence,
    responses((status = 201, description = "Evidence recorded", body = Object),
              (status = 200, description = "Repeated request", body = Object),
              (status = 400, description = "A field is missing, unknown or invalid, which `field` and `problem` name", body = InvalidFieldError),
              (status = 413, description = "The body is too large", body = ApiError),
              (status = 409, description = "Revision or request conflict", body = ApiError))
)]
pub async fn evidence(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: Extensions,
    headers: HeaderMap,
    payload: Result<Json<TokenEvidence>, JsonRejection>,
) -> Result<Response, AppError> {
    let Json(input) = payload.map_err(refused_token_body)?;
    let id = positive(&input.control_id).in_field("controlId")?;
    if !valid_id(&input.request_id) {
        return Err(invalid_field("requestId"));
    }
    let mut body = json!(input);
    body.as_object_mut()
        .ok_or_else(errors::invalid)?
        .remove("controlId");
    Call {
        state,
        internal,
        extensions,
        headers,
    }
    .send(
        Scope::CreateEvidence,
        format!("/controls/{id}/manual-evidence"),
        Some(body),
    )
    .await
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenRun {
    connector: String,
}

#[utoipa::path(
    post, path = "/api/v1/connector-runs", operation_id = "runTokenConnector",
    request_body = TokenRun,
    responses((status = 200, description = "Run requested", body = Object),
              (status = 400, description = "A field is missing, unknown or invalid, which `field` and `problem` name", body = InvalidFieldError),
              (status = 413, description = "The body is too large", body = ApiError),
              (status = 202, description = "Run accepted", body = Object))
)]
pub async fn run(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: Extensions,
    headers: HeaderMap,
    payload: Result<Json<TokenRun>, JsonRejection>,
) -> Result<Response, AppError> {
    let Json(input) = payload.map_err(refused_token_body)?;
    let path = match input.connector.as_str() {
        "github" => "/connectors/github/tests/run",
        "slack" => "/connectors/slack/run",
        "aws" => "/connectors/aws/runs",
        "azure" => "/connectors/azure/runs",
        _ => return Err(invalid_field("connector")),
    };
    let response = Call {
        state,
        internal,
        extensions,
        headers,
    }
    .send(Scope::RunConnectorCheck, path.to_owned(), Some(json!({})))
    .await?;
    // The browser response can contain connection settings and findings.
    if response.status().is_success() {
        return Ok((
            response.status(),
            Json(json!({"connector": input.connector, "requested": true})),
        )
            .into_response());
    }
    Ok(response)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenHandoff {
    engagement_id: String,
}

#[utoipa::path(
    post, path = "/api/v1/audit-handoffs", operation_id = "exportTokenHandoff",
    request_body = TokenHandoff,
    responses((status = 200, description = "Signed audit handoff", content_type = "application/zip", body = Vec<u8>),
              (status = 400, description = "A field is missing, unknown or invalid, which `field` and `problem` name", body = InvalidFieldError),
              (status = 413, description = "The body is too large", body = ApiError),
              (status = 404, description = "Engagement not found", body = ApiError),
              (status = 409, description = "Another download of the member is being prepared (`download_in_progress`)", body = ApiError),
              (status = 503, description = "Other downloads are being prepared (`server_busy`); try again shortly", body = ApiError))
)]
pub async fn handoff(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: Extensions,
    headers: HeaderMap,
    payload: Result<Json<TokenHandoff>, JsonRejection>,
) -> Result<Response, AppError> {
    let Json(input) = payload.map_err(refused_token_body)?;
    let id = engagement_id(&input.engagement_id).in_field("engagementId")?;
    Call {
        state,
        internal,
        extensions,
        headers,
    }
    .send(
        Scope::ExportAuditHandoff,
        format!("/audit-engagements/{id}/export"),
        Some(json!({})),
    )
    .await
}
