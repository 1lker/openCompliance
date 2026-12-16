//! The MCP server: the Model Context Protocol's streamable HTTP transport, answered with one JSON
//! message per POST and no event stream. It is stateless: no session is kept between calls, and
//! every call proves its AI assistant token again. It offers tools only, and every tool reads.

use axum::{
    Extension,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use open_compliance_core::{
    access::assistant::Assistant,
    api_tokens::{self, ApiToken},
    route_guard::InternalApi,
};

use super::{enabled, tools};
use crate::{AppError, AppState, ErrorCode, errors};

/// The protocol versions the server speaks, newest first.
const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The most a tool answer carries; a longer answer asks the assistant to narrow its call.
const ANSWER_LIMIT: usize = 512 * 1024;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

const INSTRUCTIONS: &str = "Open Compliance is a compliance program workspace: frameworks, controls, automated tests, policies, risks, vendors, incidents and vulnerabilities. These tools read it as the member who created the token, with that member's role: a register the role cannot open answers that the role cannot read it. Nothing here changes the workspace. Lists are paged: pass nextBefore from an answer as before for the next page. To find failing tests, call list_check_results with result=failed. To check evidence, call list_controls with freshness=stale, then list_control_evidence for one control; list_evidence_documents reads the document library and get_connector_coverage what the connectors cover.";

fn json_response(status: StatusCode, message: &Value) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        message.to_string(),
    )
        .into_response()
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A tool's answer that reports a failure to the assistant rather than to its client.
fn tool_failure(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

fn initialize(params: Option<&Value>) -> Value {
    let asked = params
        .and_then(|params| params.get("protocolVersion"))
        .and_then(Value::as_str);
    let version = asked
        .and_then(|asked| VERSIONS.iter().find(|version| **version == asked))
        .unwrap_or(&VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {
            "name": "open-compliance",
            "title": "Open Compliance",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "instructions": INSTRUCTIONS,
    })
}

fn list_tools() -> Value {
    json!({"tools": tools::TOOLS.iter().map(tools::describe).collect::<Vec<_>>()})
}

/// What a tool's read answered, as the assistant reads it.
fn answer(read: open_compliance_core::route_guard::InternalAnswer) -> Value {
    if read.too_large {
        return tool_failure(
            "The answer is too long to return. Narrow the call with a filter, or read one record.",
        );
    }
    match read.status {
        status if status.is_success() => {
            let text = String::from_utf8_lossy(&read.body).into_owned();
            json!({"content": [{"type": "text", "text": text}], "isError": false})
        }
        StatusCode::FORBIDDEN => {
            tool_failure("The member's role in this workspace cannot read this. Nothing was read.")
        }
        StatusCode::NOT_FOUND => tool_failure("Not found, or not visible to the member's role."),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            let code = serde_json::from_slice::<Value>(&read.body)
                .ok()
                .and_then(|body| body.get("error").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| "invalid_request".to_owned());
            tool_failure(&format!("The workspace refused the arguments ({code})."))
        }
        StatusCode::UNAUTHORIZED => tool_failure(
            "The member can no longer read this workspace: their membership or audit access has ended.",
        ),
        _ => tool_failure("The workspace could not answer. Try again later."),
    }
}

/// Records in Activity that the token's assistant called `tool`.
async fn record_call(
    connection: &mut sqlx::PgConnection,
    token: &ApiToken,
    tool: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, ai_assistant_tool)
         VALUES ($1, $2, 'ai_assistant_read', $3, $4)",
    )
    .bind(&token.workspace_id)
    .bind(&token.created_by_member_id)
    .bind(token.id)
    .bind(tool)
    .execute(connection)
    .await?;
    Ok(())
}

#[utoipa::path(
    post, path = "/api/v1/mcp", operation_id = "callMcpServer",
    request_body(content = Object, description = "One JSON-RPC 2.0 message of the Model Context Protocol (streamable HTTP transport): initialize, ping, tools/list, tools/call, or a notification", content_type = "application/json"),
    responses(
        (status = 200, description = "The JSON-RPC answer. A tool that cannot read what it was asked answers with isError set; a call is recorded in Activity", body = Object),
        (status = 202, description = "A notification or a response was accepted; no body"),
        (status = 400, description = "The body is not one JSON-RPC message", body = Object),
        (status = 403, description = "The workspace's MCP server is off (ai_assistant_access_off), or the token is not an AI assistant token", body = crate::ApiError),
        (status = 404, description = "The MCP server is unavailable in this mode", body = crate::ApiError),
        (status = 500, description = "The call could not be answered", body = crate::ApiError)
    ),
    security(("apiToken" = []))
)]
pub async fn serve(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let Some(assistant) = Assistant::for_token(&token) else {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    };
    if !enabled(&mut tx, &token.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::forbidden(ErrorCode::AiAssistantAccessOff));
    }
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &error(&Value::Null, PARSE_ERROR, "Parse error"),
        ));
    };
    let Some(message) = message.as_object() else {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &error(
                &Value::Null,
                INVALID_REQUEST,
                "Send one JSON-RPC message, not a batch",
            ),
        ));
    };
    let id = match message.get("id") {
        None => None,
        Some(id @ (Value::String(_) | Value::Number(_))) => Some(id.clone()),
        Some(_) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &error(
                    &Value::Null,
                    INVALID_REQUEST,
                    "The id must be a string or a number",
                ),
            ));
        }
    };
    let method = message.get("method").and_then(Value::as_str);
    // A notification, or the client's answer to a request: nothing to answer.
    let (Some(id), Some(method)) = (id, method) else {
        if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || (method.is_none()
                && !(message.contains_key("result") || message.contains_key("error")))
        {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &error(&Value::Null, INVALID_REQUEST, "Invalid request"),
            ));
        }
        return Ok(StatusCode::ACCEPTED.into_response());
    };
    let params = message.get("params");
    let answer = match method {
        "initialize" => result(&id, initialize(params)),
        "ping" => result(&id, json!({})),
        "tools/list" => result(&id, list_tools()),
        "tools/call" => {
            let name = params
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(tool) = tools::find(name) else {
                return Ok(json_response(
                    StatusCode::OK,
                    &error(&id, INVALID_PARAMS, &format!("Unknown tool: {name}")),
                ));
            };
            let address =
                match tools::address(tool, params.and_then(|params| params.get("arguments"))) {
                    Ok(address) => address,
                    Err(refused) => {
                        return Ok(json_response(
                            StatusCode::OK,
                            &result(
                                &id,
                                tool_failure(&format!("Invalid arguments. {}", refused.0)),
                            ),
                        ));
                    }
                };
            record_call(&mut tx, &token, tool.name)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            let read = assistant
                .reading(internal.get(&address, ANSWER_LIMIT, &extensions))
                .await?;
            return Ok(json_response(StatusCode::OK, &result(&id, answer(read))));
        }
        _ => error(
            &id,
            METHOD_NOT_FOUND,
            &format!("Method not found: {method}"),
        ),
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(json_response(StatusCode::OK, &answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_answers_the_clients_version_when_it_is_spoken_and_the_newest_otherwise() {
        let spoken = initialize(Some(&json!({"protocolVersion": "2025-03-26"})));
        assert_eq!(spoken["protocolVersion"], "2025-03-26");
        let unknown = initialize(Some(&json!({"protocolVersion": "1999-01-01"})));
        assert_eq!(unknown["protocolVersion"], VERSIONS[0]);
        assert_eq!(
            initialize(None)["capabilities"],
            json!({"tools": {"listChanged": false}})
        );
    }

    #[test]
    fn every_listed_tool_is_read_only() {
        for tool in list_tools()["tools"].as_array().unwrap() {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
        }
    }
}
